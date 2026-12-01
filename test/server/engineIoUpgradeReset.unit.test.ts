/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import http from 'node:http'
import net from 'node:net'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const serverScript = path.join(path.dirname(fileURLToPath(import.meta.url)), 'helpers', 'engine-io-upgrade-server.ts')

// Non-Engine.IO targets. registerWebsocketEvents leaves the path at socket.io's
// default, and Engine.IO only treats a URL as its own when it begins with
// "/socket.io/". Every other upgrade hits the same destroy-upgrade branch.
const nonEngineIoTargets = [
  '/',
  '/rest/user/login',
  '/socket.io'
]

void describe('Engine.IO upgrade on a non-socket.io path', () => {
  for (const requestTarget of nonEngineIoTargets) {
    void it(`stays up when an unauthenticated client resets an upgrade to ${requestTarget} before the destroy timeout`, async () => {
      const child = spawn(process.execPath, [
        '--import', './test/server/helpers/test-env.mjs',
        '--import', 'tsx',
        serverScript
      ], {
        cwd: path.join(path.dirname(fileURLToPath(import.meta.url)), '../..'),
        stdio: ['ignore', 'pipe', 'pipe']
      })

      let stdout = ''
      let stderr = ''
      child.stdout.setEncoding('utf8')
      child.stderr.setEncoding('utf8')
      child.stdout.on('data', (chunk: string) => { stdout += chunk })
      child.stderr.on('data', (chunk: string) => { stderr += chunk })

      try {
        const port = await readPort(child, () => stdout, () => stderr)
        await resetUpgrade(port, requestTarget, () => stdout)
        await delay(200)
        assert.equal(child.exitCode, null, `server process exited after the upgrade reset\nstderr:\n${stderr}`)
        assert.equal(await getBody(port, '/health'), 'ok')
        assert.doesNotMatch(stderr, /Unhandled 'error' event|uncaughtException|ECONNRESET/)
      } finally {
        if (child.exitCode == null && child.signalCode == null) {
          child.kill('SIGTERM')
        }
      }
    })
  }
})

function readPort (child: ReturnType<typeof spawn>, stdout: () => string, stderr: () => string): Promise<number> {
  return new Promise((resolve, reject) => {
    const onData = () => {
      const match = /^ready (\d+)$/m.exec(stdout())
      if (match != null) {
        cleanup()
        resolve(Number(match[1]))
      }
    }
    const onExit = (code: number | null, signal: NodeJS.Signals | null) => {
      cleanup()
      reject(new Error(`server exited before ready (${code ?? signal})\n${stderr()}`))
    }
    const timer = setTimeout(() => {
      cleanup()
      reject(new Error(`timed out waiting for the server\nstdout:\n${stdout()}\nstderr:\n${stderr()}`))
    }, 30000)
    const cleanup = () => {
      clearTimeout(timer)
      child.stdout.off('data', onData)
      child.off('exit', onExit)
    }
    child.stdout.on('data', onData)
    child.on('exit', onExit)
    onData()
  })
}

function resetUpgrade (port: number, requestTarget: string, stdout: () => string): Promise<void> {
  return new Promise((resolve, reject) => {
    let settled = false
    const socket = net.connect(port, '127.0.0.1')
    const timer = setTimeout(() => {
      finish(new Error(`timed out waiting for the upgrade event\n${stdout()}`))
    }, 5000)
    const poll = setInterval(() => {
      if (!stdout().includes(`upgrade ${requestTarget}`)) {
        return
      }
      clearInterval(poll)
      clearTimeout(timer)
      // The server has parsed the upgrade and dropped Node's socket error
      // listener. Reset before Engine.IO's 1000ms destroy timeout. The local
      // socket errors because we reset it; that is the client's own socket.
      socket.resetAndDestroy()
      finish()
    }, 5)

    function finish (err?: Error) {
      if (settled) {
        return
      }
      settled = true
      clearInterval(poll)
      clearTimeout(timer)
      if (err != null) {
        socket.destroy()
        reject(err)
        return
      }
      resolve()
    }

    socket.on('error', (err) => {
      if (!settled) {
        finish(err)
      }
    })
    socket.on('connect', () => {
      socket.write(
        `GET ${requestTarget} HTTP/1.1\r\n` +
        `Host: 127.0.0.1:${port}\r\n` +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n' +
        'Sec-WebSocket-Version: 13\r\n' +
        '\r\n'
      )
    })
  })
}

function getBody (port: number, requestPath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.get({ hostname: '127.0.0.1', port, path: requestPath }, (res) => {
      const chunks: Buffer[] = []
      res.on('data', (chunk: Buffer) => { chunks.push(chunk) })
      res.on('end', () => { resolve(Buffer.concat(chunks).toString('utf8')) })
    })
    req.on('error', reject)
  })
}

function delay (ms: number): Promise<void> {
  return new Promise((resolve) => { setTimeout(resolve, ms) })
}
