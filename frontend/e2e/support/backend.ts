import { spawn, type ChildProcess } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import type { Page } from "@playwright/test";

const supportDir = path.dirname(fileURLToPath(import.meta.url));
const frontendDir = path.resolve(supportDir, "..", "..");
const repoRoot = path.resolve(frontendDir, "..");
const e2eServerScript = path.join(supportDir, "e2e_server.py");
const tmpDir = path.join(frontendDir, "e2e", ".tmp");

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function resolvePython(): string {
  const candidates = [
    process.env.HOMENET_PYTHON,
    path.join(repoRoot, ".venv", "Scripts", "python.exe"),
    path.join(repoRoot, ".venv", "bin", "python"),
  ].filter((value): value is string => Boolean(value));
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return process.platform === "win32" ? "python" : "python3";
}

function sqliteUrlFor(filePath: string): string {
  return `sqlite:///${filePath.replace(/\\/g, "/")}`;
}

export interface BackendHandle {
  baseUrl: string;
  port: number;
  stop: () => Promise<void>;
}

export interface BackendOptions {
  port: number;
  seed?: "full" | "empty" | "none";
  ipfixPort?: number | null;
  pollEnabled?: boolean;
  pollInterval?: number;
  dbName?: string;
}

/**
 * Start a real backend process for a test scenario. The database is recreated from
 * deterministic seed data; no router/exporter/SNMP is ever contacted.
 */
export async function startBackend({
  port,
  seed = "full",
  ipfixPort = null,
  pollEnabled = false,
  pollInterval = 5,
  dbName = `e2e-${port}.db`,
}: BackendOptions): Promise<BackendHandle> {
  fs.mkdirSync(tmpDir, { recursive: true });
  const dbPath = path.join(tmpDir, dbName);
  const args = [
    e2eServerScript,
    "--host",
    "127.0.0.1",
    "--port",
    String(port),
    "--db-url",
    sqliteUrlFor(dbPath),
    "--seed",
    seed,
    "--reset",
  ];
  if (ipfixPort !== null) args.push("--ipfix-port", String(ipfixPort));
  if (pollEnabled) args.push("--poll-enabled", "--poll-interval", String(pollInterval));

  const child: ChildProcess = spawn(resolvePython(), args, { stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  child.stdout?.on("data", (chunk: Buffer) => (output += chunk.toString()));
  child.stderr?.on("data", (chunk: Buffer) => (output += chunk.toString()));

  const baseUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 30_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`Backend on port ${port} exited early (${child.exitCode}):\n${output}`);
    }
    try {
      const response = await fetch(`${baseUrl}/api/v1/status`);
      if (response.status === 200) {
        ready = true;
        break;
      }
    } catch {
      // not listening yet
    }
    await sleep(150);
  }
  if (!ready) {
    child.kill();
    throw new Error(`Backend on port ${port} did not become ready:\n${output}`);
  }
  return {
    baseUrl,
    port,
    stop: async () => {
      if (child.exitCode !== null) return;
      child.kill();
      const stopDeadline = Date.now() + 5000;
      while (child.exitCode === null && Date.now() < stopDeadline) await sleep(50);
      if (child.exitCode === null) child.kill("SIGKILL");
    },
  };
}

/** Forward matching browser API requests to an alternate real backend. */
export async function forwardApiTo(page: Page, baseUrl: string, pattern = "**/api/v1/**"): Promise<void> {
  await page.route(pattern, async (route) => {
    const incoming = new URL(route.request().url());
    const target = `${baseUrl}${incoming.pathname}${incoming.search}`;
    const response = await route.fetch({ url: target });
    await route.fulfill({ response });
  });
}

export async function freeUdpPort(): Promise<number> {
  const socket = dgram.createSocket("udp4");
  await new Promise<void>((resolve, reject) => {
    socket.once("error", reject);
    socket.bind(0, "127.0.0.1", () => resolve());
  });
  const { port } = socket.address();
  await new Promise<void>((resolve) => socket.close(() => resolve()));
  return port;
}

/** Hold a UDP port open so the IPFIX receiver cannot bind it (startup failure). */
export async function holdUdpPort(): Promise<{ port: number; close: () => Promise<void> }> {
  const socket = dgram.createSocket("udp4");
  await new Promise<void>((resolve, reject) => {
    socket.once("error", reject);
    socket.bind(0, "127.0.0.1", () => resolve());
  });
  const { port } = socket.address();
  return {
    port,
    close: () => new Promise<void>((resolve) => socket.close(() => resolve())),
  };
}

function ipfixSet(setId: number, payload: Buffer): Buffer {
  const header = Buffer.alloc(4);
  header.writeUInt16BE(setId, 0);
  header.writeUInt16BE(4 + payload.length, 2);
  return Buffer.concat([header, payload]);
}

function uint64(value: number): Buffer {
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(BigInt(value));
  return buffer;
}

function ipv4(text: string): Buffer {
  return Buffer.from(text.split(".").map((part) => Number(part)));
}

/** Build a minimal valid IPFIX v10 datagram (template + one 1000-byte LAN upload flow). */
export function buildIpfixDatagram({
  octets = 1000,
  src = "192.168.1.10",
  dst = "203.0.113.20",
}: { octets?: number; src?: string; dst?: string } = {}): Buffer {
  const fields: [number, number][] = [
    [1, 8],
    [8, 4],
    [12, 4],
  ];
  const templateBody = Buffer.alloc(4 + fields.length * 4);
  templateBody.writeUInt16BE(256, 0);
  templateBody.writeUInt16BE(fields.length, 2);
  fields.forEach(([ie, length], index) => {
    templateBody.writeUInt16BE(ie, 4 + index * 4);
    templateBody.writeUInt16BE(length, 6 + index * 4);
  });
  const templateSet = ipfixSet(2, templateBody);
  const record = Buffer.concat([uint64(octets), ipv4(src), ipv4(dst)]);
  const dataSet = ipfixSet(256, record);
  const body = Buffer.concat([templateSet, dataSet]);
  const header = Buffer.alloc(16);
  header.writeUInt16BE(10, 0);
  header.writeUInt16BE(16 + body.length, 2);
  header.writeUInt32BE(Math.floor(Date.now() / 1000), 4);
  header.writeUInt32BE(0, 8);
  header.writeUInt32BE(0, 12);
  return Buffer.concat([header, body]);
}

export async function sendIpfixDatagram(port: number): Promise<void> {
  const socket = dgram.createSocket("udp4");
  try {
    await new Promise<void>((resolve, reject) => {
      socket.send(buildIpfixDatagram(), port, "127.0.0.1", (error) => (error ? reject(error) : resolve()));
    });
  } finally {
    await new Promise<void>((resolve) => socket.close(() => resolve()));
  }
}
