/*
 * Copyright Contributors to the OpenCue Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { promises as fs } from "fs";
import path from "path";

// Optional per-site allow-list (colon-separated absolute prefixes), shared with
// the other log routes. When set, only files under one of these roots are read.
function allowedLogRoots(): string[] {
  return (process.env.CUEWEB_LOG_ROOTS ?? "")
    .split(":")
    .map((r) => r.trim())
    .filter(Boolean);
}

export type LogPathResult =
  | { ok: true; realPath: string }
  | { ok: false; status: number; error: string };

/**
 * Validates a caller-supplied log path and returns its canonical form.
 * The path must be absolute, free of NUL bytes, resolve (via realpath, which
 * follows symlinks) to an existing regular file and, when CUEWEB_LOG_ROOTS is
 * configured, lie inside one of the allowed roots. The result must only be
 * passed to non-shell APIs (execFile / fs), never interpolated into a shell
 * command.
 */
export async function resolveLogPath(rawPath: string | null): Promise<LogPathResult> {
  if (!rawPath || rawPath.includes("\0") || !path.isAbsolute(rawPath)) {
    return { ok: false, status: 400, error: "Invalid 'path' parameter" };
  }

  let realPath: string;
  try {
    realPath = await fs.realpath(path.resolve(rawPath));
  } catch {
    return { ok: false, status: 404, error: "Log file not found" };
  }

  const rawRoots = allowedLogRoots();
  if (rawRoots.length > 0) {
    const roots = (
      await Promise.all(
        rawRoots.map(async (r) => {
          try {
            return await fs.realpath(path.resolve(r));
          } catch {
            return null;
          }
        }),
      )
    ).filter((r): r is string => r !== null);
    const inAllowedRoot = roots.some((root) => {
      const rel = path.relative(root, realPath);
      return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
    });
    if (!inAllowedRoot) {
      return { ok: false, status: 403, error: "Path is outside the allowed log roots" };
    }
  }

  try {
    const stat = await fs.stat(realPath);
    if (!stat.isFile()) {
      return { ok: false, status: 400, error: "Not a file" };
    }
  } catch {
    return { ok: false, status: 404, error: "Log file not found" };
  }

  return { ok: true, realPath };
}
