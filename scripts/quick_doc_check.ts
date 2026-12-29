#!/usr/bin/env node
/**
 * Quick XML Documentation Check.
 * Lightweight script for rapid feedback during development.
 * Only reports the count of files with undocumented public type declarations.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { collectCsFiles } from "./check_xml_docs.ts";

const PUBLIC_TYPE_RE = /^\s*public\s+(class|interface|enum|struct|record|delegate)/;
const PUBLIC_IDENT_RE = /\bpublic[a-zA-Z]/;
const ASSIGNMENT_PUBLIC_RE = /=[^=].*public/;
const CALL_PUBLIC_RE = /\(.*public/;

function countFilesWithUndocumentedTypes(projectRoot: string): number {
  const srcDir = path.join(projectRoot, "src");
  if (!existsSync(srcDir) || !statSync(srcDir).isDirectory()) {
    throw new Error(`Source directory not found: ${srcDir}`);
  }

  const files = collectCsFiles(srcDir);
  let count = 0;

  for (const filePath of files) {
    const lines = readFileSync(filePath, "utf8").split(/\r?\n/);
    let prev = "";
    let prev2 = "";
    let prev3 = "";

    for (const line of lines) {
      if (PUBLIC_TYPE_RE.test(line)) {
        const hasXmlDoc =
          prev.includes("///") || prev2.includes("///") || prev3.includes("///");
        if (
          !hasXmlDoc &&
          !PUBLIC_IDENT_RE.test(line) &&
          !ASSIGNMENT_PUBLIC_RE.test(line) &&
          !CALL_PUBLIC_RE.test(line)
        ) {
          count++;
          break;
        }
      }
      prev3 = prev2;
      prev2 = prev;
      prev = line;
    }
  }

  return count;
}

function printHelp(): void {
  console.log(`Quick XML Documentation Check
Lightweight check for undocumented public type declarations under src/.

Usage:
  node scripts/quick_doc_check.ts
  node scripts/quick_doc_check.ts --help

Options:
  -h, --help    Show this help message and exit

Exit codes:
  0  All public APIs documented
  1  Undocumented public types found or invalid input`);
}

function main(argv: readonly string[]): number {
  for (const arg of argv) {
    if (arg === "-h" || arg === "--help") {
      printHelp();
      return 0;
    }
    console.error(`Unknown argument: ${arg}`);
    return 1;
  }

  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const projectRoot = path.dirname(scriptDir);

  let count: number;
  try {
    count = countFilesWithUndocumentedTypes(projectRoot);
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    return 1;
  }

  if (count === 0) {
    console.log("✅ All public APIs documented");
    return 0;
  }

  console.log(`❌ Found ${count} files with undocumented members`);
  console.log("Run: node scripts/check_xml_docs.ts for details");
  return 1;
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  process.exitCode = main(process.argv.slice(2));
}
