#!/usr/bin/env node
"use strict";

const https = require("https");
const fs = require("fs");
const path = require("path");
const { spawn, execSync } = require("child_process");
const { URL } = require("url");

const PORT = parseInt(process.env.VAST_INSTANCE_PORT || "1895", 10);
const VAST_INSTANCE_PASSWORD = process.env.VAST_INSTANCE_PASSWORD;
const LOG_LEVEL = process.env.LOG_LEVEL || "info";
const LOG_LEVEL_ORDER = ["error", "warn", "info", "debug"];

const CERT_DIR = path.join("/");
const CERT_PATH = path.join(CERT_DIR, "cert.pem");
const KEY_PATH = path.join(CERT_DIR, "key.pem");

const logEnabled = (level) =>
  LOG_LEVEL_ORDER.indexOf(level) <= LOG_LEVEL_ORDER.indexOf(LOG_LEVEL);

const log = (level, message, extra = "") => {
  if (!logEnabled(level)) return;
  const time = new Date().toISOString();
  const tail = extra ? ` ${extra}` : "";
  console[level](`[${time}] [${level.toUpperCase()}] ${message}${tail}`);
};

const respond = (res, status, body, headers = {}) => {
  res.writeHead(status, {
    "Content-Type": "text/plain; charset=utf-8",
    ...headers,
  });
  res.end(body);
};

const readJsonBody = (req) =>
  new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      if (!chunks.length) {
        resolve(null);
        return;
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        resolve(parsed);
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });

const extractPassword = (req, url, body) => {
  const header = req.headers["x-command-password"];
  if (header) return header;
  if (body && body.password) return body.password;
  const param = url.searchParams.get("password");
  if (param) return param;
  return null;
};

const extractCommand = (url, body) => {
  if (body && body.command) return body.command;
  const cmd = url.searchParams.get("cmd");
  return cmd || null;
};

const streamCommand = (command, res) => {
  const child = spawn(command, {
    shell: true,
    env: process.env,
  });

  const closeWithCode = (code) => {
    res.write(`\n[exit code: ${code}]\n`);
    res.end();
  };

  const forward = (stream) =>
    stream &&
    stream.on("data", (chunk) => {
      res.write(chunk);
    });

  forward(child.stdout);
  forward(child.stderr);

  child.on("close", (code) => {
    closeWithCode(code ?? -1);
  });

  child.on("error", (err) => {
    log("error", "Failed to spawn command", err.message);
    if (!res.writableEnded) {
      res.write(String(err));
      res.end();
    }
  });

  res.on("close", () => {
    if (child.exitCode === null) {
      child.kill("SIGTERM");
    }
  });
};

const ensureCertificate = () => {
  try {
    if (!fs.existsSync(CERT_DIR)) {
      fs.mkdirSync(CERT_DIR, { recursive: true });
    }

    if (fs.existsSync(CERT_PATH) && fs.existsSync(KEY_PATH)) {
      log("info", "Using existing self-signed certificate");
      return;
    }

    log("info", "Generating self-signed certificate...");
    
    const opensslCommand = `openssl req -x509 -newkey rsa:4096 -keyout "${KEY_PATH}" -out "${CERT_PATH}" -days 365 -nodes -subj "/C=US/ST=State/L=City/O=Organization/CN=localhost"`;
    
    execSync(opensslCommand, { stdio: "inherit" });
    
    fs.chmodSync(KEY_PATH, 0o600);
    
    log("info", "Self-signed certificate generated successfully");
  } catch (err) {
    log("error", "Failed to generate certificate", err.message);
    throw err;
  }
};

const getHttpsOptions = () => {
  ensureCertificate();
  
  return {
    key: fs.readFileSync(KEY_PATH),
    cert: fs.readFileSync(CERT_PATH),
  };
};

const requestHandler = async (req, res) => {
  const url = new URL(req.url || "/", "http://localhost");
  log("debug", "Incoming request", `${req.method} ${url.pathname}`);

  if (url.pathname === "/healthz") {
    respond(res, 200, "ok");
    return;
  }

  if (url.pathname === "/upload") {
    if (!["POST", "PUT"].includes(req.method || "")) {
      respond(res, 405, "Method Not Allowed");
      return;
    }

    if (!VAST_INSTANCE_PASSWORD) {
      respond(
        res,
        503,
        "Server password not configured (COMMAND_SERVER_PASSWORD)."
      );
      return;
    }

    const providedPassword = extractPassword(req, url, null);
    if (!providedPassword) {
      respond(res, 401, "Missing password.");
      return;
    }
    if (providedPassword !== VAST_INSTANCE_PASSWORD) {
      respond(res, 403, "Invalid password.");
      return;
    }

    const targetPath = url.searchParams.get("path");
    if (!targetPath) {
      respond(res, 400, "Missing 'path' query parameter.");
      return;
    }

    const resolvedPath = path.isAbsolute(targetPath)
      ? targetPath
      : path.join(process.cwd(), targetPath);

    try {
      await fs.promises.mkdir(path.dirname(resolvedPath), { recursive: true });
    } catch (err) {
      log("error", "Failed to create directory for upload", err.message);
      respond(res, 500, "Failed to create directory.");
      return;
    }

    const writeStream = fs.createWriteStream(resolvedPath);

    writeStream.on("error", (err) => {
      log("error", "Failed to write uploaded file", err.message);
      if (!res.writableEnded) {
        respond(res, 500, "Failed to write file.");
      }
    });

    writeStream.on("finish", () => {
      if (!res.writableEnded) {
        respond(res, 200, "File uploaded.");
      }
    });

    req.on("error", (err) => {
      log("error", "Request stream error during upload", err.message);
      writeStream.destroy(err);
    });

    req.pipe(writeStream);
    return;
  }

  if (url.pathname !== "/run") {
    respond(res, 404, "Not Found");
    return;
  }

  if (!["GET", "POST"].includes(req.method || "")) {
    respond(res, 405, "Method Not Allowed");
    return;
  }

  if (!VAST_INSTANCE_PASSWORD) {
    respond(
      res,
      503,
      "Server password not configured (COMMAND_SERVER_PASSWORD)."
    );
    return;
  }

  let body = null;
  if (req.method === "POST") {
    try {
      body = await readJsonBody(req);
    } catch (err) {
      respond(res, 400, "Invalid JSON body.");
      return;
    }
  }

  const providedPassword = extractPassword(req, url, body);
  if (!providedPassword) {
    respond(res, 401, "Missing password.");
    return;
  }
  if (providedPassword !== VAST_INSTANCE_PASSWORD) {
    respond(res, 403, "Invalid password.");
    return;
  }

  const command = extractCommand(url, body);
  if (!command) {
    respond(res, 400, "No command provided.");
    return;
  }

  log("info", "Executing command", command);
  res.writeHead(200, {
    "Content-Type": "text/plain; charset=utf-8",
    "Transfer-Encoding": "chunked",
  });
  streamCommand(command, res);
};

const server = https.createServer(getHttpsOptions(), requestHandler);

server.listen(PORT, "0.0.0.0", () => {
  log("info", `HTTPS server listening on 0.0.0.0:${PORT}`);
});