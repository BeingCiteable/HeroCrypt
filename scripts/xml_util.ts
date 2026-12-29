export interface XmlElement {
  tag: string;
  localName: string;
  attributes: Map<string, string>;
  children: XmlElement[];
  text: string;
}

const NAME_CHAR_RE = /^[A-Za-z0-9_.:-]$/;
const NAME_START_RE = /^[A-Za-z_:]$/;

function localNameOf(tag: string): string {
  const idx = tag.indexOf(":");
  return idx >= 0 ? tag.slice(idx + 1) : tag;
}

function decodeEntities(raw: string): string {
  return raw.replace(/&([^;\s]*);|&/g, (full, entity: string | undefined) => {
    if (entity === undefined) {
      throw new Error("Invalid XML: unescaped ampersand");
    }
    switch (entity) {
      case "lt":
        return "<";
      case "gt":
        return ">";
      case "amp":
        return "&";
      case "quot":
        return "\"";
      case "apos":
        return "'";
      default: {
        if (entity.startsWith("#x") || entity.startsWith("#X")) {
          const hex = entity.slice(2);
          if (!/^[0-9A-Fa-f]+$/.test(hex)) {
            throw new Error(`Invalid XML character reference: ${full}`);
          }
          const code = Number.parseInt(hex, 16);
          if (code <= 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
            throw new Error(`Invalid XML character code: ${full}`);
          }
          return String.fromCodePoint(code);
        }
        if (entity.startsWith("#")) {
          const dec = entity.slice(1);
          if (!/^[0-9]+$/.test(dec)) {
            throw new Error(`Invalid XML character reference: ${full}`);
          }
          const code = Number.parseInt(dec, 10);
          if (code <= 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
            throw new Error(`Invalid XML character code: ${full}`);
          }
          return String.fromCodePoint(code);
        }
        throw new Error(`Unknown XML entity: ${full}`);
      }
    }
  });
}

export function parseXml(input: string | Buffer): XmlElement {
  let src = typeof input === "string" ? input : input.toString("utf8");
  if (src.startsWith("\uFEFF")) {
    src = src.slice(1);
  }
  const len = src.length;
  let pos = 0;

  function skipWs(): void {
    while (pos < len && (src[pos] === " " || src[pos] === "\t" || src[pos] === "\r" || src[pos] === "\n")) {
      pos++;
    }
  }

  function skipComment(): void {
    pos += 4; // <!--
    const end = src.indexOf("-->", pos);
    if (end < 0) {
      throw new Error("Invalid XML: unclosed comment");
    }
    if (src.slice(pos, end).includes("--")) {
      throw new Error("Invalid XML: '--' is not allowed inside a comment");
    }
    pos = end + 3;
  }

  function skipPi(): void {
    pos += 2; // <?
    const end = src.indexOf("?>", pos);
    if (end < 0) {
      throw new Error("Invalid XML: unclosed processing instruction");
    }
    pos = end + 2;
  }

  function skipDoctype(): void {
    pos += 9; // <!DOCTYPE
    let quote: string | null = null;
    while (pos < len) {
      const ch = src[pos];
      if (quote !== null) {
        if (ch === quote) quote = null;
      } else if (ch === "\"" || ch === "'") {
        quote = ch;
      } else if (ch === "[") {
        throw new Error("Invalid XML: DOCTYPE internal subsets are not allowed");
      } else if (ch === ">") {
        pos++;
        return;
      }
      pos++;
    }
    throw new Error("Invalid XML: unclosed DOCTYPE");
  }

  function skipMisc(allowDoctype: boolean): void {
    let sawDoctype = false;
    while (pos < len) {
      skipWs();
      if (src.startsWith("<!--", pos)) {
        skipComment();
      } else if (src.startsWith("<?", pos)) {
        skipPi();
      } else if (allowDoctype && !sawDoctype && src.startsWith("<!DOCTYPE", pos)) {
        sawDoctype = true;
        skipDoctype();
      } else {
        break;
      }
    }
  }

  function readName(): string {
    if (pos >= len || !NAME_START_RE.test(src[pos])) {
      throw new Error(`Invalid XML: expected name at offset ${pos}`);
    }
    const start = pos;
    pos++;
    while (pos < len && NAME_CHAR_RE.test(src[pos])) {
      pos++;
    }
    return src.slice(start, pos);
  }

  function parseElement(): XmlElement {
    if (src[pos] !== "<") {
      throw new Error(`Invalid XML: expected '<' at offset ${pos}`);
    }
    pos++;
    const tag = readName();
    const attributes = new Map<string, string>();

    while (pos < len) {
      const hadWs = pos < len && /\s/.test(src[pos]);
      skipWs();
      if (src.startsWith("/>", pos)) {
        pos += 2;
        return { tag, localName: localNameOf(tag), attributes, children: [], text: "" };
      }
      if (src[pos] === ">") {
        pos++;
        break;
      }
      if (!hadWs) {
        throw new Error(`Invalid XML: missing whitespace before attribute at offset ${pos}`);
      }
      const attrName = readName();
      if (attributes.has(attrName)) {
        throw new Error(`Invalid XML: duplicate attribute '${attrName}'`);
      }
      skipWs();
      if (src[pos] !== "=") {
        throw new Error(`Invalid XML: expected '=' after attribute '${attrName}'`);
      }
      pos++;
      skipWs();
      const quote = src[pos];
      if (quote !== "\"" && quote !== "'") {
        throw new Error(`Invalid XML: expected quoted value for attribute '${attrName}'`);
      }
      pos++;
      const valStart = pos;
      while (pos < len && src[pos] !== quote) {
        if (src[pos] === "<") {
          throw new Error(`Invalid XML: '<' is not allowed in attribute '${attrName}'`);
        }
        pos++;
      }
      if (pos >= len) {
        throw new Error(`Invalid XML: unclosed attribute '${attrName}'`);
      }
      const rawVal = src.slice(valStart, pos);
      pos++; // closing quote
      attributes.set(attrName, decodeEntities(rawVal));
    }

    const children: XmlElement[] = [];
    const textParts: string[] = [];

    while (pos < len) {
      if (src.startsWith("</", pos)) {
        pos += 2;
        const closeTag = readName();
        skipWs();
        if (src[pos] !== ">") {
          throw new Error(`Invalid XML: expected '>' in closing tag '${closeTag}'`);
        }
        pos++;
        if (closeTag !== tag) {
          throw new Error(`Invalid XML: mismatched closing tag '</${closeTag}>' for '<${tag}>'`);
        }
        return {
          tag,
          localName: localNameOf(tag),
          attributes,
          children,
          text: textParts.join(""),
        };
      }
      if (src.startsWith("<!--", pos)) {
        skipComment();
      } else if (src.startsWith("<![CDATA[", pos)) {
        pos += 9;
        const end = src.indexOf("]]>", pos);
        if (end < 0) {
          throw new Error("Invalid XML: unclosed CDATA section");
        }
        textParts.push(src.slice(pos, end));
        pos = end + 3;
      } else if (src.startsWith("<?", pos)) {
        skipPi();
      } else if (src[pos] === "<") {
        children.push(parseElement());
      } else {
        const nextLt = src.indexOf("<", pos);
        if (nextLt < 0) {
          throw new Error(`Invalid XML: unclosed element '<${tag}>'`);
        }
        const chunk = src.slice(pos, nextLt);
        if (chunk.includes("]]>")) {
          throw new Error("Invalid XML: ']]>' is not allowed in character data");
        }
        textParts.push(decodeEntities(chunk));
        pos = nextLt;
      }
    }

    throw new Error(`Invalid XML: unclosed element '<${tag}>'`);
  }

  skipMisc(true);
  if (pos >= len || src[pos] !== "<") {
    throw new Error("Invalid XML: missing root element");
  }
  const root = parseElement();
  skipMisc(false);
  if (pos !== len) {
    throw new Error(`Invalid XML: unexpected trailing content at offset ${pos}`);
  }
  return root;
}

export function findChild(element: XmlElement, localName: string): XmlElement | undefined {
  return element.children.find((child) => child.localName === localName);
}

export function findChildText(element: XmlElement, localName: string): string | undefined {
  const child = findChild(element, localName);
  return child ? child.text : undefined;
}

export function findAllDescendants(element: XmlElement, localName: string): XmlElement[] {
  const result: XmlElement[] = [];
  const stack: XmlElement[] = [...element.children].reverse();
  while (stack.length > 0) {
    const current = stack.pop()!;
    if (current.localName === localName) {
      result.push(current);
    }
    for (let i = current.children.length - 1; i >= 0; i--) {
      stack.push(current.children[i]);
    }
  }
  return result;
}

export function findDescendant(element: XmlElement, localName: string): XmlElement | undefined {
  const stack: XmlElement[] = [...element.children].reverse();
  while (stack.length > 0) {
    const current = stack.pop()!;
    if (current.localName === localName) {
      return current;
    }
    for (let i = current.children.length - 1; i >= 0; i--) {
      stack.push(current.children[i]);
    }
  }
  return undefined;
}

export function findPathText(element: XmlElement, pathSegments: readonly string[]): string | undefined {
  let current: XmlElement | undefined = element;
  for (const segment of pathSegments) {
    current = current.children.find((child) => child.tag === segment || child.localName === segment);
    if (!current) {
      return undefined;
    }
  }
  return current.text;
}

export function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("\"", "&quot;")
    .replaceAll("'", "&apos;");
}
