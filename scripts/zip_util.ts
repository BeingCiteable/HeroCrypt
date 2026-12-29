import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { crc32 as zlibCrc32, deflateRawSync, inflateRawSync } from "node:zlib";

export interface ZipReadOptions {
  maxEntries?: number;
  maxEntryBytes?: number;
  maxTotalBytes?: number;
}

export interface ZipCreateEntry {
  name: string;
  data: Buffer;
  method?: 0 | 8;
}

interface CentralDirectoryEntry {
  versionMadeBy: number;
  flags: number;
  compressionMethod: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
  diskStart: number;
  externalAttr: number;
  localHeaderOffset: number;
  rawName: Buffer;
  name: string;
}

const SIG_LFH = 0x04034b50;
const SIG_CDH = 0x02014b50;
const SIG_EOCD = 0x06054b50;
const SIG_ZIP64_EOCD = 0x06064b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;

const DEFAULT_MAX_ENTRIES = 10_000;
const DEFAULT_MAX_ENTRY_BYTES = 128 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024;

function toSafeNumber(value: bigint, field: string): number {
  if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error(`Invalid ZIP64 ${field}: value out of range`);
  }
  return Number(value);
}

function validateZipEntryPath(name: string): void {
  if (
    name.length === 0 ||
    name.includes("\0") ||
    name.includes("\\") ||
    name.startsWith("/") ||
    /^[A-Za-z]:/.test(name) ||
    name.split("/").includes("..")
  ) {
    throw new Error(`Unsafe ZIP path: ${name}`);
  }
}

function parseZip64Extra(
  extra: Buffer,
  needUncompressed: boolean,
  needCompressed: boolean,
  needOffset: boolean,
  needDisk: boolean,
): {
  uncompressedSize?: number;
  compressedSize?: number;
  localHeaderOffset?: number;
  diskStart?: number;
} {
  let pos = 0;
  while (pos + 4 <= extra.length) {
    const headerId = extra.readUInt16LE(pos);
    const dataSize = extra.readUInt16LE(pos + 2);
    pos += 4;
    if (pos + dataSize > extra.length) {
      throw new Error("Invalid ZIP: truncated extra field");
    }
    if (headerId === 0x0001) {
      let fieldPos = pos;
      const end = pos + dataSize;
      const result: {
        uncompressedSize?: number;
        compressedSize?: number;
        localHeaderOffset?: number;
        diskStart?: number;
      } = {};
      if (needUncompressed) {
        if (fieldPos + 8 > end) {
          throw new Error("Invalid ZIP64 extra field: missing uncompressed size");
        }
        result.uncompressedSize = toSafeNumber(extra.readBigUInt64LE(fieldPos), "uncompressed size");
        fieldPos += 8;
      }
      if (needCompressed) {
        if (fieldPos + 8 > end) {
          throw new Error("Invalid ZIP64 extra field: missing compressed size");
        }
        result.compressedSize = toSafeNumber(extra.readBigUInt64LE(fieldPos), "compressed size");
        fieldPos += 8;
      }
      if (needOffset) {
        if (fieldPos + 8 > end) {
          throw new Error("Invalid ZIP64 extra field: missing local header offset");
        }
        result.localHeaderOffset = toSafeNumber(extra.readBigUInt64LE(fieldPos), "local header offset");
        fieldPos += 8;
      }
      if (needDisk) {
        if (fieldPos + 4 > end) {
          throw new Error("Invalid ZIP64 extra field: missing disk start");
        }
        result.diskStart = extra.readUInt32LE(fieldPos);
      }
      return result;
    }
    pos += dataSize;
  }
  throw new Error("Invalid ZIP: missing required ZIP64 extra field");
}

function findEocd(buf: Buffer): {
  eocdOffset: number;
  cdEndOffset: number;
  totalEntries: number;
  cdSize: number;
  cdOffset: number;
} {
  if (buf.length < 22) {
    throw new Error("Invalid ZIP: archive is too small");
  }
  const minOffset = Math.max(0, buf.length - 22 - 65535);
  let eocdOffset = -1;
  for (let offset = buf.length - 22; offset >= minOffset; offset--) {
    if (buf.readUInt32LE(offset) === SIG_EOCD) {
      const commentLength = buf.readUInt16LE(offset + 20);
      if (offset + 22 + commentLength === buf.length) {
        eocdOffset = offset;
        break;
      }
    }
  }
  if (eocdOffset < 0) {
    throw new Error("Invalid ZIP: missing End of Central Directory or unexpected trailing bytes");
  }

  let diskNumber = buf.readUInt16LE(eocdOffset + 4);
  let cdStartDisk = buf.readUInt16LE(eocdOffset + 6);
  let diskEntries = buf.readUInt16LE(eocdOffset + 8);
  let totalEntries = buf.readUInt16LE(eocdOffset + 10);
  let cdSize = buf.readUInt32LE(eocdOffset + 12);
  let cdOffset = buf.readUInt32LE(eocdOffset + 16);
  let cdEndOffset = eocdOffset;

  const hasZip64Locator =
    eocdOffset >= 20 && buf.readUInt32LE(eocdOffset - 20) === SIG_ZIP64_LOCATOR;
  const needsZip64 =
    diskNumber === 0xffff ||
    cdStartDisk === 0xffff ||
    diskEntries === 0xffff ||
    totalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff;

  if (needsZip64 && !hasZip64Locator) {
    throw new Error("Invalid ZIP: ZIP64 sentinel present without ZIP64 locator");
  }

  if (hasZip64Locator) {
    const locatorOffset = eocdOffset - 20;
    const zip64Disk = buf.readUInt32LE(locatorOffset + 4);
    const zip64EocdOffset = toSafeNumber(buf.readBigUInt64LE(locatorOffset + 8), "EOCD offset");
    const totalDisks = buf.readUInt32LE(locatorOffset + 16);
    if (zip64Disk !== 0 || totalDisks !== 1) {
      throw new Error("Invalid ZIP: multi-disk ZIP64 archives are not supported");
    }
    if (zip64EocdOffset + 56 > locatorOffset) {
      throw new Error("Invalid ZIP: truncated ZIP64 End of Central Directory");
    }
    if (buf.readUInt32LE(zip64EocdOffset) !== SIG_ZIP64_EOCD) {
      throw new Error("Invalid ZIP: bad ZIP64 End of Central Directory signature");
    }
    const zip64RecordSize = toSafeNumber(buf.readBigUInt64LE(zip64EocdOffset + 4), "EOCD record size");
    if (zip64EocdOffset + 12 + zip64RecordSize !== locatorOffset) {
      throw new Error("Invalid ZIP: unexpected gap between ZIP64 EOCD and locator");
    }
    diskNumber = buf.readUInt32LE(zip64EocdOffset + 16);
    cdStartDisk = buf.readUInt32LE(zip64EocdOffset + 20);
    diskEntries = toSafeNumber(buf.readBigUInt64LE(zip64EocdOffset + 24), "disk entries");
    totalEntries = toSafeNumber(buf.readBigUInt64LE(zip64EocdOffset + 32), "total entries");
    cdSize = toSafeNumber(buf.readBigUInt64LE(zip64EocdOffset + 40), "central directory size");
    cdOffset = toSafeNumber(buf.readBigUInt64LE(zip64EocdOffset + 48), "central directory offset");
    cdEndOffset = zip64EocdOffset;
  }

  if (diskNumber !== 0 || cdStartDisk !== 0 || diskEntries !== totalEntries) {
    throw new Error("Invalid ZIP: multi-disk archives are not supported");
  }
  if (cdOffset + cdSize !== cdEndOffset) {
    throw new Error("Invalid ZIP: central directory bounds do not match EOCD");
  }

  return { eocdOffset, cdEndOffset, totalEntries, cdSize, cdOffset };
}

export function readZipBuffer(
  buf: Buffer,
  label = "<buffer>",
  options: ZipReadOptions = {},
): Map<string, Buffer> {
  const maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES;
  const maxEntryBytes = options.maxEntryBytes ?? DEFAULT_MAX_ENTRY_BYTES;
  const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;

  const { totalEntries, cdSize, cdOffset } = findEocd(buf);
  if (totalEntries > maxEntries) {
    throw new Error(`ZIP archive exceeds maximum entry limit (${maxEntries}): ${label}`);
  }

  const entries: CentralDirectoryEntry[] = [];
  const seenNames = new Set<string>();
  let pos = cdOffset;
  const cdEnd = cdOffset + cdSize;

  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > cdEnd) {
      throw new Error("Invalid ZIP: truncated central directory entry");
    }
    if (buf.readUInt32LE(pos) !== SIG_CDH) {
      throw new Error("Invalid ZIP: bad central directory header signature");
    }
    const versionMadeBy = buf.readUInt16LE(pos + 4);
    const flags = buf.readUInt16LE(pos + 8);
    const compressionMethod = buf.readUInt16LE(pos + 10);
    const crc32 = buf.readUInt32LE(pos + 16);
    let compressedSize = buf.readUInt32LE(pos + 20);
    let uncompressedSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    let diskStart = buf.readUInt16LE(pos + 34);
    const externalAttr = buf.readUInt32LE(pos + 38);
    let localHeaderOffset = buf.readUInt32LE(pos + 42);

    const headerEnd = pos + 46 + nameLen + extraLen + commentLen;
    if (headerEnd > cdEnd) {
      throw new Error("Invalid ZIP: central directory entry exceeds central directory bounds");
    }

    const rawName = buf.subarray(pos + 46, pos + 46 + nameLen);
    const extra = buf.subarray(pos + 46 + nameLen, pos + 46 + nameLen + extraLen);

    const needUncomp = uncompressedSize === 0xffffffff;
    const needComp = compressedSize === 0xffffffff;
    const needOffset = localHeaderOffset === 0xffffffff;
    const needDisk = diskStart === 0xffff;
    if (needUncomp || needComp || needOffset || needDisk) {
      const z64 = parseZip64Extra(extra, needUncomp, needComp, needOffset, needDisk);
      if (z64.uncompressedSize !== undefined) uncompressedSize = z64.uncompressedSize;
      if (z64.compressedSize !== undefined) compressedSize = z64.compressedSize;
      if (z64.localHeaderOffset !== undefined) localHeaderOffset = z64.localHeaderOffset;
      if (z64.diskStart !== undefined) diskStart = z64.diskStart;
    }

    if ((flags & 0x0001) !== 0) {
      throw new Error("Invalid ZIP: encrypted entries are not supported");
    }
    if (compressionMethod !== 0 && compressionMethod !== 8) {
      throw new Error(`Invalid ZIP: unsupported compression method ${compressionMethod}`);
    }
    if (diskStart !== 0) {
      throw new Error("Invalid ZIP: multi-disk entry is not supported");
    }
    if ((versionMadeBy >> 8) === 3 && ((externalAttr >>> 16) & 0o170000) === 0o120000) {
      throw new Error("Invalid ZIP: symbolic link entries are not allowed");
    }

    const name = (flags & 0x0800) !== 0 ? rawName.toString("utf8") : rawName.toString("latin1");
    validateZipEntryPath(name);
    if (seenNames.has(name)) {
      throw new Error(`Duplicate ZIP entries: ${label}`);
    }
    seenNames.add(name);

    entries.push({
      versionMadeBy,
      flags,
      compressionMethod,
      crc32,
      compressedSize,
      uncompressedSize,
      diskStart,
      externalAttr,
      localHeaderOffset,
      rawName,
      name,
    });
    pos = headerEnd;
  }

  if (pos !== cdEnd) {
    throw new Error("Invalid ZIP: unexpected trailing bytes inside central directory");
  }

  const localRanges: Array<{ start: number; end: number }> = [];
  const files = new Map<string, Buffer>();
  let totalBytes = 0;

  for (const entry of entries) {
    const lfh = entry.localHeaderOffset;
    if (lfh + 30 > cdOffset) {
      throw new Error(`Invalid ZIP: local file header out of bounds for ${entry.name}`);
    }
    if (buf.readUInt32LE(lfh) !== SIG_LFH) {
      throw new Error(`Invalid ZIP: bad local file header signature for ${entry.name}`);
    }
    const localFlags = buf.readUInt16LE(lfh + 6);
    const localMethod = buf.readUInt16LE(lfh + 8);
    const localCrc = buf.readUInt32LE(lfh + 14);
    const localCompSize = buf.readUInt32LE(lfh + 18);
    const localUncompSize = buf.readUInt32LE(lfh + 22);
    const localNameLen = buf.readUInt16LE(lfh + 26);
    const localExtraLen = buf.readUInt16LE(lfh + 28);

    const dataStart = lfh + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + entry.compressedSize;
    if (dataStart > cdOffset || dataEnd > cdOffset) {
      throw new Error(`Invalid ZIP: entry data out of bounds for ${entry.name}`);
    }

    const localRawName = buf.subarray(lfh + 30, lfh + 30 + localNameLen);
    if (!localRawName.equals(entry.rawName)) {
      throw new Error(`Invalid ZIP: local and central directory filenames differ for ${entry.name}`);
    }
    if (localMethod !== entry.compressionMethod) {
      throw new Error(`Invalid ZIP: local and central directory methods differ for ${entry.name}`);
    }
    if ((localFlags & 0x0008) === 0) {
      if (localCrc !== entry.crc32) {
        throw new Error(`Invalid ZIP: local and central directory CRC differ for ${entry.name}`);
      }
      if (localCompSize !== 0xffffffff && localCompSize !== entry.compressedSize) {
        throw new Error(`Invalid ZIP: local and central directory compressed size differ for ${entry.name}`);
      }
      if (localUncompSize !== 0xffffffff && localUncompSize !== entry.uncompressedSize) {
        throw new Error(`Invalid ZIP: local and central directory uncompressed size differ for ${entry.name}`);
      }
    }

    localRanges.push({ start: lfh, end: dataEnd });

    if (entry.uncompressedSize > maxEntryBytes) {
      throw new Error(`ZIP entry exceeds size limit (${maxEntryBytes} bytes): ${entry.name}`);
    }
    totalBytes += entry.uncompressedSize;
    if (totalBytes > maxTotalBytes) {
      throw new Error(`ZIP archive exceeds total uncompressed size limit (${maxTotalBytes} bytes): ${label}`);
    }

    if (entry.name.endsWith("/")) {
      if (entry.uncompressedSize !== 0) {
        throw new Error(`Invalid ZIP: directory entry has non-zero size: ${entry.name}`);
      }
      continue;
    }

    const compressed = buf.subarray(dataStart, dataEnd);
    let data: Buffer;
    if (entry.compressionMethod === 0) {
      if (entry.compressedSize !== entry.uncompressedSize) {
        throw new Error(`Invalid ZIP: stored entry size mismatch for ${entry.name}`);
      }
      data = Buffer.from(compressed);
    } else {
      data = inflateRawSync(compressed, { maxOutputLength: maxEntryBytes });
    }

    if (data.length !== entry.uncompressedSize) {
      throw new Error(`Invalid ZIP: uncompressed size mismatch for ${entry.name}`);
    }
    if ((zlibCrc32(data) >>> 0) !== (entry.crc32 >>> 0)) {
      throw new Error(`Invalid ZIP: CRC-32 mismatch for ${entry.name}`);
    }

    files.set(entry.name, data);
  }

  localRanges.sort((a, b) => a.start - b.start);
  for (let i = 1; i < localRanges.length; i++) {
    if (localRanges[i].start < localRanges[i - 1].end) {
      throw new Error(`Invalid ZIP: overlapping entry data in ${label}`);
    }
  }

  return files;
}

export function readZipArchive(archivePath: string, options?: ZipReadOptions): Map<string, Buffer> {
  return readZipBuffer(readFileSync(archivePath), archivePath, options);
}

export function extractZipBuffer(
  buf: Buffer,
  destDir: string,
  options?: ZipReadOptions,
): void {
  const resolvedRoot = path.resolve(destDir);
  const files = readZipBuffer(buf, "<git-archive>", options);
  for (const [name, data] of files) {
    const target = path.resolve(resolvedRoot, ...name.split("/"));
    if (target !== resolvedRoot && !target.startsWith(resolvedRoot + path.sep)) {
      throw new Error(`Unsafe ZIP extraction target: ${name}`);
    }
    mkdirSync(path.dirname(target), { recursive: true });
    writeFileSync(target, data);
  }
}

export function createZipBuffer(entries: readonly ZipCreateEntry[]): Buffer {
  const localParts: Buffer[] = [];
  const cdParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, "utf8");
    const method = entry.method ?? 0;
    const rawData = entry.data;
    const compressed = method === 8 ? deflateRawSync(rawData) : rawData;
    const crc = zlibCrc32(rawData) >>> 0;
    const flags = 0x0800; // UTF-8 filename

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(SIG_LFH, 0);
    lfh.writeUInt16LE(20, 4); // version needed
    lfh.writeUInt16LE(flags, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(0, 10); // mod time
    lfh.writeUInt16LE(0, 12); // mod date
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(rawData.length, 22);
    lfh.writeUInt16LE(nameBytes.length, 26);
    lfh.writeUInt16LE(0, 28); // extra len
    localParts.push(lfh, nameBytes, compressed);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(SIG_CDH, 0);
    cdh.writeUInt16LE(20, 4); // version made by
    cdh.writeUInt16LE(20, 6); // version needed
    cdh.writeUInt16LE(flags, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(rawData.length, 24);
    cdh.writeUInt16LE(nameBytes.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(0, 38);
    cdh.writeUInt32LE(offset, 42);
    cdParts.push(cdh, nameBytes);

    offset += 30 + nameBytes.length + compressed.length;
  }

  const cdBuffer = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(SIG_EOCD, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuffer.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuffer, eocd]);
}
