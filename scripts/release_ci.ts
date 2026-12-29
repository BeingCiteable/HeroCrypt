#!/usr/bin/env node
/**
 * Fail closed unless the exact source has a complete successful main-push CI run.
 *
 * Read-only GitHub Actions API calls use the existing GH_TOKEN. All required jobs
 * must belong to one latest successful attempt; after partial reruns, rerun all jobs.
 */
import { execFileSync } from "node:child_process";
import { realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

export const WORKFLOW_PATH = ".github/workflows/ci.yml";
export const WORKFLOW_NAME = "Build and Test";

export interface WorkflowInfo {
  id?: unknown;
  name?: unknown;
  path?: unknown;
  state?: unknown;
}

export interface WorkflowRun {
  id?: unknown;
  run_attempt?: unknown;
  workflow_id?: unknown;
  name?: unknown;
  path?: unknown;
  event?: unknown;
  head_branch?: unknown;
  head_sha?: unknown;
  status?: unknown;
  conclusion?: unknown;
  head_repository?: { full_name?: unknown };
}

export interface WorkflowStep {
  name?: unknown;
  status?: unknown;
  conclusion?: unknown;
}

export interface WorkflowJob {
  id?: unknown;
  run_id?: unknown;
  head_sha?: unknown;
  name?: unknown;
  status?: unknown;
  conclusion?: unknown;
  steps?: WorkflowStep[];
}

function buildRequiredJobs(): Readonly<Record<string, readonly string[]>> {
  const jobs: Record<string, readonly string[]> = {};

  for (const osName of ["ubuntu-latest", "windows-latest"] as const) {
    for (const framework of ["net8.0", "net9.0", "net10.0", "net11.0"] as const) {
      jobs[`Build and Test (${osName}, ${framework})`] = ["Build", "Run tests"];
    }
  }

  jobs["Build and Test (macos-latest)"] = [
    "Build (net8.0)",
    "Run tests (net8.0)",
    "Build (net9.0)",
    "Run tests (net9.0)",
    "Build (net10.0)",
    "Run tests (net10.0)",
    "Build (net11.0)",
    "Run tests (net11.0)",
  ];

  jobs["Extract Build Configuration"] = ["Extract configuration"];
  jobs["Verify coverage report"] = ["Validate coverage and publish summary"];
  jobs["Code Quality"] = ["Build (with warnings as errors)", "Check formatting"];
  jobs["Dependency Review"] = ["Dependency Review"];

  for (const osName of ["ubuntu-latest", "windows-latest"] as const) {
    jobs[`Validate Release Package (${osName})`] = [
      "Test package validation gates",
      "Restore locked dependencies and fail closed on audit errors",
      "Build, pack, validate and reproduce the Release payload",
      "Smoke-test packaged public APIs on each runtime",
    ];
  }

  jobs[".NET 11 GA consumer (linux-x64 JIT and NativeAOT)"] = [
    "Checkout exact package source",
    "Download this run's stable-built Linux package",
    "Setup exact .NET 11 GA SDK",
    "Verify exact source and package identity",
    "Execute .NET 11 GA JIT and native consumers with negative controls",
    "Retain .NET 11 GA consumer evidence",
  ];

  jobs[".NET 11 GA consumer (win-x64 managed JIT)"] = [
    "Checkout exact package source",
    "Download this run's stable-built Windows package",
    "Setup exact .NET 11 GA SDK",
    "Verify exact source and package identity",
    "Execute Windows .NET 11 GA JIT consumer with negative controls",
    "Retain Windows .NET 11 GA consumer evidence",
  ];

  jobs[".NET 11 GA full suite (linux-x64 runtime)"] = [
    "Checkout exact test source",
    "Setup stable build SDKs",
    "Build complete test assembly with locked stable dependencies",
    "Setup exact .NET 11 GA SDK",
    "Execute complete suite on exact .NET 11 GA runtime",
    "Retain full .NET 11 GA suite evidence",
  ];

  jobs[".NET 11 GA compiler (linux-x64 original TFMs)"] = [
    "Checkout exact compiler source",
    "Setup existing target SDKs",
    "Setup exact .NET 11 GA SDK",
    "Compile original TFMs and execute complete suite",
    "Retain .NET 11 GA compiler evidence",
  ];

  jobs["netstandard2.0 memory-clear consumer (.NET 10 host)"] = [
    "Checkout exact source",
    "Setup .NET SDKs",
    "Build the netstandard2.0 library with locked dependencies",
    "Build .NET 10 consumer against the exact netstandard2.0 DLL",
    "Cross-check digest, zeroization, and forced-collection regression",
    "Retain raw assembly identity and per-call GC evidence",
  ];

  jobs["netstandard2.1 consumer (.NET 10 host)"] = [
    "Checkout exact source",
    "Setup .NET SDKs",
    "Build the netstandard2.1 library with locked dependencies",
    "Build .NET 10 consumer against the exact netstandard2.1 DLL",
    "Run netstandard2.1 KDF, JOSE signature, and protocol verification",
    "Retain netstandard2.1 consumer evidence",
  ];

  return jobs;
}

export const REQUIRED_JOBS: Readonly<Record<string, readonly string[]>> = buildRequiredJobs();

function isPositiveInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0;
}

export function selectRun(
  workflow: WorkflowInfo,
  runs: readonly WorkflowRun[],
  commit: string,
  repository: string,
): WorkflowRun & { id: number; run_attempt: number; head_sha: string } {
  if (
    workflow.path !== WORKFLOW_PATH ||
    workflow.name !== WORKFLOW_NAME ||
    workflow.state !== "active" ||
    typeof workflow.id !== "number" ||
    !Number.isInteger(workflow.id)
  ) {
    throw new Error("CI workflow identity is missing, changed, or inactive");
  }

  const matching = runs.filter(
    (run) =>
      run.workflow_id === workflow.id &&
      run.path === WORKFLOW_PATH &&
      run.name === WORKFLOW_NAME &&
      run.event === "push" &&
      run.head_branch === "main" &&
      run.head_sha === commit &&
      run.head_repository?.full_name === repository,
  );

  if (matching.length === 0) {
    throw new Error("No exact-source Build and Test push/main run exists");
  }

  // Do not allow an older success to hide a later failed or pending run.
  let latest = matching[0];
  for (let i = 1; i < matching.length; i++) {
    const candidate = matching[i];
    const candId = typeof candidate.id === "number" ? candidate.id : -1;
    const latestId = typeof latest.id === "number" ? latest.id : -1;
    const candAttempt = typeof candidate.run_attempt === "number" ? candidate.run_attempt : -1;
    const latestAttempt = typeof latest.run_attempt === "number" ? latest.run_attempt : -1;
    if (candId > latestId || (candId === latestId && candAttempt > latestAttempt)) {
      latest = candidate;
    }
  }

  if (
    latest.status !== "completed" ||
    latest.conclusion !== "success" ||
    !isPositiveInt(latest.id) ||
    !isPositiveInt(latest.run_attempt)
  ) {
    throw new Error("Latest exact-source CI run/attempt is not completed successfully");
  }

  return latest as WorkflowRun & { id: number; run_attempt: number; head_sha: string };
}

export function validateJobs(
  run: Pick<WorkflowRun, "id" | "head_sha">,
  jobs: readonly WorkflowJob[],
): void {
  const names = jobs.map((job) => (typeof job.name === "string" ? job.name : ""));
  const uniqueNames = new Set(names);
  const requiredNames = Object.keys(REQUIRED_JOBS);
  if (
    names.length !== uniqueNames.size ||
    !requiredNames.every((required) => uniqueNames.has(required))
  ) {
    throw new Error(
      "CI attempt is missing required jobs or has duplicate job names; rerun all jobs",
    );
  }

  for (const job of jobs) {
    if (
      job.run_id !== run.id ||
      job.head_sha !== run.head_sha ||
      job.status !== "completed" ||
      job.conclusion !== "success"
    ) {
      throw new Error(`CI job is not successful for this source/run: ${String(job.name)}`);
    }

    const steps = new Map<string, WorkflowStep>();
    for (const step of job.steps ?? []) {
      if (typeof step.name === "string") {
        steps.set(step.name, step);
      }
    }

    const jobName = String(job.name);
    for (const stepName of REQUIRED_JOBS[jobName] ?? []) {
      const step = steps.get(stepName);
      if (!step || step.status !== "completed" || step.conclusion !== "success") {
        throw new Error(`Required CI step did not pass: ${jobName} / ${stepName}`);
      }
    }
  }
}

export function githubApi(endpoint: string, paginate = false): unknown {
  const args = ["api", endpoint];
  if (paginate) {
    args.push("--paginate", "--slurp");
  }
  const stdout = execFileSync("gh", args, {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  return JSON.parse(stdout);
}

export function verifyCi(repository: string, commit: string): void {
  if (
    !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository) ||
    !/^[0-9a-f]{40}$/.test(commit)
  ) {
    throw new Error("Expected a repository owner/name and full commit SHA");
  }

  const base = `repos/${repository}/actions`;
  const workflow = githubApi(`${base}/workflows/ci.yml`) as WorkflowInfo;
  if (typeof workflow.id !== "number" || !Number.isInteger(workflow.id)) {
    throw new Error("CI workflow identity is missing, changed, or inactive");
  }

  const endpoint = `${base}/workflows/${workflow.id}/runs?branch=main&event=push&head_sha=${commit}&per_page=100`;
  const runPages = githubApi(endpoint, true) as Array<{ workflow_runs: WorkflowRun[] }>;
  const runs = runPages.flatMap((page) => page.workflow_runs);
  const run = selectRun(workflow, runs, commit, repository);

  const jobPages = githubApi(
    `${base}/runs/${run.id}/attempts/${run.run_attempt}/jobs?per_page=100`,
    true,
  ) as Array<{ total_count: number; jobs: WorkflowJob[] }>;
  const jobs = jobPages.flatMap((page) => page.jobs);
  if (jobPages.length === 0 || jobs.length !== jobPages[0].total_count) {
    throw new Error("Incomplete CI jobs response");
  }

  validateJobs(run, jobs);

  // Re-read the latest run after fetching jobs, catching a rerun started meanwhile.
  const latestPages = githubApi(endpoint, true) as Array<{ workflow_runs: WorkflowRun[] }>;
  const latestRuns = latestPages.flatMap((page) => page.workflow_runs);
  const latest = selectRun(workflow, latestRuns, commit, repository);
  if (latest.id !== run.id || latest.run_attempt !== run.run_attempt) {
    throw new Error("CI run/attempt changed during verification; retry after CI finishes");
  }

  process.stdout.write(
    `Verified ${jobs.length} successful exact-source CI jobs: run ${run.id}, attempt ${run.run_attempt}, commit ${commit}\n`,
  );
}

const USAGE = `Usage: node scripts/release_ci.ts --repository <owner/name> --commit <sha>

Fail closed unless the exact source has a complete successful main-push CI run.

Options:
  --repository <owner/name>  GitHub repository (required)
  --commit <sha>             Full 40-char lowercase commit SHA (required)
  -h, --help                 Show this help message and exit
`;

function main(argv: string[]): void {
  try {
    const parsed = parseArgs({
      args: argv,
      allowPositionals: false,
      strict: true,
      options: {
        repository: { type: "string" },
        commit: { type: "string" },
        help: { type: "boolean", short: "h" },
      },
    });
    if (parsed.values.help) {
      process.stdout.write(USAGE);
      process.exit(0);
    }
    if (!parsed.values.repository || !parsed.values.commit) {
      throw new Error("--repository and --commit are required");
    }
    verifyCi(parsed.values.repository, parsed.values.commit);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`Release CI gate failed: ${message}\n`);
    process.exit(1);
  }
}

function isMainModule(metaUrl: string): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(metaUrl));
  } catch {
    return path.resolve(entry) === path.resolve(fileURLToPath(metaUrl));
  }
}

if (isMainModule(import.meta.url)) {
  main(process.argv.slice(2));
}
