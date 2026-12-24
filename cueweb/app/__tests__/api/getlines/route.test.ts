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

import { NextRequest } from "next/server";

// Mock dependencies BEFORE importing the module under test
const mockExecFile = jest.fn();
const mockResolveLogPath = jest.fn();
const mockHandleError = jest.fn();

jest.mock("@/lib/log_path", () => ({
  resolveLogPath: (...args: any[]) => mockResolveLogPath(...args),
}));

jest.mock("child_process", () => ({
  execFile: (...args: any[]) => mockExecFile(...args),
}));

jest.mock("util", () => ({
  promisify: (fn: any) => fn,
}));

jest.mock("@/app/utils/notify_utils", () => ({
  handleError: (...args: any[]) => mockHandleError(...args),
}));

// NOW import the module under test
import { GET } from "@/app/api/getlines/route";

describe("GET /api/getlines - Command Injection Prevention", () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  const createMockRequest = (params: Record<string, string>): NextRequest => {
    const url = new URL("http://localhost/api/getlines");
    Object.entries(params).forEach(([key, value]) => {
      url.searchParams.set(key, value);
    });
    return new NextRequest(url);
  };

  describe("Command injection attack prevention", () => {
    it("should reject path with shell metacharacters (semicolon)", async () => {
      const maliciousPath = "/dev/null;id;#";
      mockResolveLogPath.mockResolvedValue({
        ok: false,
        status: 404,
        error: "Log file not found",
      });

      const request = createMockRequest({
        path: maliciousPath,
        start: "1",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(404);
      expect(data.error).toBe("Log file not found");
      expect(mockResolveLogPath).toHaveBeenCalledWith(maliciousPath);
      // execFile should never be called with malicious input
      expect(mockExecFile).not.toHaveBeenCalled();
    });

    it("should reject path with command substitution", async () => {
      const maliciousPath = "/tmp/log$(whoami)";
      mockResolveLogPath.mockResolvedValue({
        ok: false,
        status: 404,
        error: "Log file not found",
      });

      const request = createMockRequest({
        path: maliciousPath,
        start: "1",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(404);
      expect(mockExecFile).not.toHaveBeenCalled();
    });

    it("should reject path with pipe operator", async () => {
      const maliciousPath = "/tmp/log | cat /etc/passwd";
      mockResolveLogPath.mockResolvedValue({
        ok: false,
        status: 404,
        error: "Log file not found",
      });

      const request = createMockRequest({
        path: maliciousPath,
        start: "1",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(404);
      expect(mockExecFile).not.toHaveBeenCalled();
    });
  });

  describe("Parameter validation", () => {
    it("should reject missing path parameter", async () => {
      const request = createMockRequest({
        start: "1",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(500);
      expect(data.message).toBe("Query parameter not provided");
      expect(mockResolveLogPath).not.toHaveBeenCalled();
      expect(mockExecFile).not.toHaveBeenCalled();
    });

    it("should reject missing start parameter", async () => {
      const request = createMockRequest({
        path: "/tmp/test.log",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(500);
      expect(data.message).toBe("Query parameter not provided");
      expect(mockExecFile).not.toHaveBeenCalled();
    });

    it("should reject missing end parameter", async () => {
      const request = createMockRequest({
        path: "/tmp/test.log",
        start: "1",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(500);
      expect(data.message).toBe("Query parameter not provided");
      expect(mockExecFile).not.toHaveBeenCalled();
    });

    it("should reject non-integer start parameter", async () => {
      const request = createMockRequest({
        path: "/tmp/test.log",
        start: "abc",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data.error).toBe("start and end must be integers");
      expect(mockResolveLogPath).not.toHaveBeenCalled();
      expect(mockExecFile).not.toHaveBeenCalled();
    });

    it("should reject non-integer end parameter", async () => {
      const request = createMockRequest({
        path: "/tmp/test.log",
        start: "1",
        end: "10.5",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data.error).toBe("start and end must be integers");
      expect(mockExecFile).not.toHaveBeenCalled();
    });

    it("should reject start parameter with shell metacharacters", async () => {
      const request = createMockRequest({
        path: "/tmp/test.log",
        start: "1;id",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data.error).toBe("start and end must be integers");
      expect(mockExecFile).not.toHaveBeenCalled();
    });

    it("should reject end parameter with command injection attempt", async () => {
      const request = createMockRequest({
        path: "/tmp/test.log",
        start: "1",
        end: "10$(whoami)",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data.error).toBe("start and end must be integers");
      expect(mockExecFile).not.toHaveBeenCalled();
    });
  });

  describe("Secure command execution", () => {
    it("should use execFile (not exec) with array arguments for valid request", async () => {
      const validPath = "/tmp/test.log";
      const canonicalPath = "/real/path/to/test.log";
      
      mockResolveLogPath.mockResolvedValue({
        ok: true,
        realPath: canonicalPath,
      });

      mockExecFile.mockResolvedValue({
        stdout: "line1\nline2\nline3\n",
        stderr: "",
      });

      const request = createMockRequest({
        path: validPath,
        start: "1",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.lines).toBe("line1\nline2\nline3\n");
      
      // Verify resolveLogPath was called with user input
      expect(mockResolveLogPath).toHaveBeenCalledWith(validPath);
      
      // Verify execFile was called with safe array arguments (no shell interpolation)
      expect(mockExecFile).toHaveBeenCalledWith(
        "sed",
        ["-n", "1,10p", "--", canonicalPath],
        { timeout: 10000 }
      );
    });

    it("should pass canonicalized path to execFile, not user input", async () => {
      const userPath = "/tmp/../tmp/test.log";
      const canonicalPath = "/tmp/test.log";
      
      mockResolveLogPath.mockResolvedValue({
        ok: true,
        realPath: canonicalPath,
      });

      mockExecFile.mockResolvedValue({
        stdout: "content\n",
        stderr: "",
      });

      const request = createMockRequest({
        path: userPath,
        start: "5",
        end: "15",
      });

      await GET(request);

      // The canonicalized path should be used, not the user-supplied path
      expect(mockExecFile).toHaveBeenCalledWith(
        "sed",
        ["-n", "5,15p", "--", canonicalPath],
        { timeout: 10000 }
      );
    });

    it("should include timeout to prevent DoS", async () => {
      mockResolveLogPath.mockResolvedValue({
        ok: true,
        realPath: "/tmp/test.log",
      });

      mockExecFile.mockResolvedValue({
        stdout: "content\n",
        stderr: "",
      });

      const request = createMockRequest({
        path: "/tmp/test.log",
        start: "1",
        end: "100",
      });

      await GET(request);

      // Verify timeout is set
      expect(mockExecFile).toHaveBeenCalledWith(
        expect.any(String),
        expect.any(Array),
        expect.objectContaining({ timeout: 10000 })
      );
    });
  });

  describe("Path validation integration", () => {
    it("should reject path outside allowlist", async () => {
      mockResolveLogPath.mockResolvedValue({
        ok: false,
        status: 403,
        error: "Path is outside the allowed log roots",
      });

      const request = createMockRequest({
        path: "/etc/passwd",
        start: "1",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(403);
      expect(data.error).toBe("Path is outside the allowed log roots");
      expect(mockExecFile).not.toHaveBeenCalled();
    });

    it("should reject non-existent file", async () => {
      mockResolveLogPath.mockResolvedValue({
        ok: false,
        status: 404,
        error: "Log file not found",
      });

      const request = createMockRequest({
        path: "/tmp/nonexistent.log",
        start: "1",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(404);
      expect(data.error).toBe("Log file not found");
      expect(mockExecFile).not.toHaveBeenCalled();
    });

    it("should reject directory path", async () => {
      mockResolveLogPath.mockResolvedValue({
        ok: false,
        status: 400,
        error: "Not a file",
      });

      const request = createMockRequest({
        path: "/tmp",
        start: "1",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data.error).toBe("Not a file");
      expect(mockExecFile).not.toHaveBeenCalled();
    });
  });

  describe("Error handling", () => {
    it("should handle execFile errors gracefully", async () => {
      mockResolveLogPath.mockResolvedValue({
        ok: true,
        realPath: "/tmp/test.log",
      });

      mockExecFile.mockRejectedValue(new Error("Command failed"));

      const request = createMockRequest({
        path: "/tmp/test.log",
        start: "1",
        end: "10",
      });

      const response = await GET(request);
      const data = await response.json();

      expect(response.status).toBe(500);
      expect(data.error).toBe("Unable to read log file");
    });
  });
});

