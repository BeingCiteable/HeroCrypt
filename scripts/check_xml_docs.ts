#!/usr/bin/env node
/**
 * XML Documentation Checker for C# Projects.
 * Verifies that all public members have XML documentation (///).
 * Works without dotnet SDK - uses regex pattern matching with zero npm dependencies.
 *
 * Usage:
 *   node scripts/check_xml_docs.ts [directory]
 *   Exit code 0: All public members documented
 *   Exit code 1: Missing documentation found
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface XmlDocIssue {
  file: string;
  line: number;
  text: string;
}

export interface XmlDocCheckResult {
  totalFiles: number;
  filesWithIssues: number;
  totalUndocumented: number;
  issues: XmlDocIssue[];
}

const PUBLIC_CANDIDATE_RE = /^\s*((\[[^\]]*\]\s*)*public\s)/;
const XML_DOC_LINE_RE = /^\s*\/\/\//;
const COMMENT_RE = /^\s*\/\//;
const MULTILINE_COMMENT_RE = /^\s*\*/;
const ATTRIBUTE_RE = /^\s*\[/;
const PREPROCESSOR_RE = /^\s*#/;
const USING_RE = /^\s*using /;
const NAMESPACE_RE = /^\s*namespace /;
const CLOSING_BRACE_RE = /^\s*\}/;
const METHOD_CALL_PUBLIC_RE = /[a-z][a-zA-Z0-9]*\(.*public/;
const ASSIGNMENT_PUBLIC_RE = /=[^=].*public/;
const PUBLIC_IDENT_RE = /\bpublic[a-zA-Z]/;
const AUTO_PROP_ACCESSOR_LINE_RE = /^\s*public\s+(get|set)\s*[;{]/;
const AUTO_PROP_INLINE_RE = /\{\s*(get|set)\s*(;|\{)/;

function isDeclaration(line: string): boolean {
  if (COMMENT_RE.test(line)) return false;
  if (MULTILINE_COMMENT_RE.test(line)) return false;
  if (ATTRIBUTE_RE.test(line)) return false;
  if (PREPROCESSOR_RE.test(line)) return false;
  if (USING_RE.test(line)) return false;
  if (NAMESPACE_RE.test(line)) return false;
  if (CLOSING_BRACE_RE.test(line)) return false;

  if (METHOD_CALL_PUBLIC_RE.test(line)) return false;
  if (ASSIGNMENT_PUBLIC_RE.test(line)) return false;
  if (PUBLIC_IDENT_RE.test(line)) return false;

  if (!PUBLIC_CANDIDATE_RE.test(line)) return false;

  if (AUTO_PROP_ACCESSOR_LINE_RE.test(line)) return false;
  if (AUTO_PROP_INLINE_RE.test(line)) return false;

  return true;
}

export function collectCsFiles(srcDir: string): string[] {
  const results: string[] = [];

  function walk(currentDir: string): void {
    const entries = readdirSync(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "obj" || entry.name === "bin") {
          continue;
        }
        walk(fullPath);
      } else if (entry.isFile() && entry.name.endsWith(".cs")) {
        results.push(fullPath);
      }
    }
  }

  walk(srcDir);
  results.sort((a, b) => {
    const normA = path.relative(srcDir, a).split(path.sep).join("/");
    const normB = path.relative(srcDir, b).split(path.sep).join("/");
    if (normA < normB) return -1;
    if (normA > normB) return 1;
    return 0;
  });
  return results;
}

export function checkXmlDocs(projectRoot: string): XmlDocCheckResult {
  const srcDir = path.join(projectRoot, "src");
  if (!existsSync(srcDir) || !statSync(srcDir).isDirectory()) {
    throw new Error(`Source directory not found: ${srcDir}`);
  }

  const files = collectCsFiles(srcDir);
  const issues: XmlDocIssue[] = [];
  let filesWithIssues = 0;

  for (const filePath of files) {
    const relPath = path.relative(projectRoot, filePath).split(path.sep).join("/");
    const content = readFileSync(filePath, "utf8");
    const lines = content.split(/\r?\n/);
    const prevLines = ["", "", "", "", ""];
    let fileHasIssues = false;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];

      if (PUBLIC_CANDIDATE_RE.test(line) && isDeclaration(line)) {
        const hasXmlDoc = prevLines.some((prev) => XML_DOC_LINE_RE.test(prev));
        if (!hasXmlDoc) {
          fileHasIssues = true;
          issues.push({ file: relPath, line: i + 1, text: line });
        }
      }

      prevLines[4] = prevLines[3];
      prevLines[3] = prevLines[2];
      prevLines[2] = prevLines[1];
      prevLines[1] = prevLines[0];
      prevLines[0] = line;
    }

    if (fileHasIssues) {
      filesWithIssues++;
    }
  }

  return {
    totalFiles: files.length,
    filesWithIssues,
    totalUndocumented: issues.length,
    issues,
  };
}

function printHelp(): void {
  console.log(`XML Documentation Checker for C# Projects
Verifies that all public members have XML documentation (///).

Usage:
  node scripts/check_xml_docs.ts [directory]
  node scripts/check_xml_docs.ts --help

Options:
  -h, --help    Show this help message and exit

Exit codes:
  0  All public members are documented
  1  Missing documentation found or invalid input`);
}

function main(argv: readonly string[]): number {
  let targetDir: string | undefined;

  for (const arg of argv) {
    if (arg === "-h" || arg === "--help") {
      printHelp();
      return 0;
    }
    if (arg.startsWith("-")) {
      console.error(`Unknown option: ${arg}`);
      return 1;
    }
    if (targetDir !== undefined) {
      console.error(`Unexpected extra argument: ${arg}`);
      return 1;
    }
    targetDir = arg;
  }

  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const projectRoot = path.resolve(targetDir ?? path.dirname(scriptDir));
  const srcDir = path.join(projectRoot, "src");

  console.log("========================================");
  console.log("XML Documentation Checker");
  console.log("========================================");
  console.log("");
  console.log(`Project root: ${projectRoot}`);
  console.log(`Source directory: ${srcDir}`);
  console.log("");

  let result: XmlDocCheckResult;
  try {
    result = checkXmlDocs(projectRoot);
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    return 1;
  }

  console.log("----------------------------------------");
  console.log("Results:");
  console.log("----------------------------------------");

  if (result.totalUndocumented > 0) {
    let currentFile = "";
    for (const issue of result.issues) {
      if (issue.file !== currentFile) {
        currentFile = issue.file;
        console.log(`\n${currentFile}:`);
      }
      console.log(`  Line ${issue.line}: ${issue.text}`);
    }

    console.log("");
    console.log("========================================");
    console.log("FAILED: Missing XML Documentation");
    console.log("========================================");
    console.log(`Files checked: ${result.totalFiles}`);
    console.log(`Files with issues: ${result.filesWithIssues}`);
    console.log(`Total undocumented members: ${result.totalUndocumented}`);
    console.log("");
    console.log("Please add XML documentation (///) to all public members.");
    console.log("Example:");
    console.log("  /// <summary>");
    console.log("  /// Description of the member");
    console.log("  /// </summary>");
    console.log("  public void MyMethod() { }");
    return 1;
  }

  console.log("");
  console.log(`✓ All public members are documented! (${result.totalFiles} files checked)`);
  console.log("");
  console.log("========================================");
  console.log("SUCCESS: Zero documentation warnings");
  console.log("========================================");
  return 0;
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  process.exitCode = main(process.argv.slice(2));
}
