/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import http from 'node:http'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import WebSocket from 'ws'

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const harnessPath = path.join(repoRoot, 'test/api/helpers/socket-io-error-harness.ts')
const attackerOrigin = 'https://attacker.example'

interface RunningServer {
  child: ChildProcessWithoutNullStreams
  port: number
  stderr: string
}

function httpRequest (port: number, method: string, requestPath: string, body?: string): Promise<{ status: number, body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      method,
      path: requestPath,
      headers: {
        Origin: attackerOrigin,
        ...(body !== undefined
          ? {
              'Content-Type': 'text/plain;charset=UTF-8',
              'Content-Length': Buffer.byteLength(body)
            }
          : {})
      }
    }, (res) => {
      const chunks: Buffer[] = []
      res.on('data', (chunk: Buffer) => chunks.push(chunk))
      res.on('end', () => {
        resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
      })
    })
    req.setTimeout(4000, () => {
      req.destroy()
      reject(new Error(`${method} ${requestPath} timed out`))
    })
    req.on('error', reject)
    if (body !== undefined) req.write(body)
    req.end()
  })
}

async function startServer (): Promise<RunningServer> {
  const child = spawn(process.execPath, ['--import', 'tsx', harnessPath], {
    cwd: repoRoot,
    stdio: ['ignore', 'pipe', 'pipe']
  })
  let stdout = ''
  let stderr = ''
  child.stderr.on('data', (chunk: Buffer) => {
    stderr += chunk.toString('utf8')
  })
  const port = await new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(new Error(`websocket harness did not start\n${stderr}`))
    }, 20000)
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8')
      const match = stdout.match(/ready (\d+)/)
      if (match) {
        clearTimeout(timer)
        resolve(Number(match[1]))
      }
    })
    child.once('exit', (code) => {
      clearTimeout(timer)
      reject(new Error(`websocket harness exited before ready (${code})\n${stderr}`))
    })
  })
  return { child, port, stderr }
}

async function stopServer (server: RunningServer): Promise<void> {
  if (server.child.exitCode !== null || server.child.signalCode !== null) return
  server.child.kill('SIGKILL')
  await new Promise((resolve) => server.child.once('exit', resolve))
}

async function waitUntilSettled (server: RunningServer): Promise<number | null> {
  if (server.child.exitCode !== null) return server.child.exitCode
  return await new Promise((resolve) => {
    const timer = setTimeout(() => {
      server.child.off('exit', onExit)
      resolve(server.child.exitCode)
    }, 1000)
    const onExit = (code: number | null) => {
      clearTimeout(timer)
      resolve(code)
    }
    server.child.once('exit', onExit)
  })
}

async function connectPolling (port: number): Promise<string> {
  const opened = await httpRequest(port, 'GET', '/socket.io/?EIO=4&transport=polling')
  assert.equal(opened.status, 200)
  const sid = JSON.parse(opened.body.slice(1)).sid as string
  assert.equal(typeof sid, 'string')
  const connected = await httpRequest(port, 'POST', `/socket.io/?EIO=4&transport=polling&sid=${encodeURIComponent(sid)}`, '40')
  assert.equal(connected.status, 200)
  const acked = await httpRequest(port, 'GET', `/socket.io/?EIO=4&transport=polling&sid=${encodeURIComponent(sid)}`)
  assert.equal(acked.status, 200)
  assert.ok(acked.body.includes('40'), 'namespace connect acknowledgement')
  return sid
}

async function postPollingPacket (port: number, sid: string, packet: string): Promise<void> {
  const posted = await httpRequest(port, 'POST', `/socket.io/?EIO=4&transport=polling&sid=${encodeURIComponent(sid)}`, packet)
  assert.equal(posted.status, 200)
}

function connectWebSocket (port: number): Promise<WebSocket> {
  const ws = new WebSocket(`ws://127.0.0.1:${port}/socket.io/?EIO=4&transport=websocket`, {
    headers: { Origin: attackerOrigin }
  })
  const messages: string[] = []
  ws.on('message', (data: WebSocket.RawData, isBinary: boolean) => {
    if (!isBinary) messages.push(data.toString())
  })
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      ws.terminate()
      reject(new Error('websocket handshake timed out'))
    }, 4000)
    ws.once('error', (err) => {
      clearTimeout(timer)
      reject(err)
    })
    const waitFor = (prefix: string) => {
      const existing = messages.find((message) => message.startsWith(prefix))
      if (existing !== undefined) return Promise.resolve(existing)
      return new Promise<string>((resolve, reject) => {
        const messageTimer = setTimeout(() => reject(new Error(`timed out waiting for ${prefix}`)), 4000)
        const onMessage = () => {
          const found = messages.find((message) => message.startsWith(prefix))
          if (found === undefined) return
          clearTimeout(messageTimer)
          ws.off('message', onMessage)
          resolve(found)
        }
        ws.on('message', onMessage)
      })
    }
    ws.once('open', () => {
      waitFor('0')
        .then(() => {
          ws.send('40')
          return waitFor('40')
        })
        .then(() => {
          clearTimeout(timer)
          resolve(ws)
        })
        .catch((err) => {
          clearTimeout(timer)
          ws.terminate()
          reject(err)
        })
    })
  })
}

async function assertStillServing (server: RunningServer, label: string): Promise<void> {
  const exitCode = await waitUntilSettled(server)
  assert.equal(exitCode, null, `${label}: the process that serves the application must stay up`)
  assert.equal(server.child.signalCode, null, `${label}: the process must not be killed`)
  const page = await httpRequest(server.port, 'GET', '/')
  assert.equal(page.status, 200, `${label}: HTTP listeners on the same server must still respond`)
  const sid = await connectPolling(server.port)
  assert.equal(typeof sid, 'string')
}

void describe('socket.io unhandled error event', { concurrency: 1 }, () => {
  void it('a remote polling client cannot crash the process with an error event', async () => {
    const server = await startServer()
    try {
      const sid = await connectPolling(server.port)
      await postPollingPacket(server.port, sid, '42["notification received","not-a-flag"]')
      await assertStillServing(server, 'benign polling event')
      const attackSid = await connectPolling(server.port)
      await postPollingPacket(server.port, attackSid, '42["error"]')
      await assertStillServing(server, 'polling error event')
    } finally {
      await stopServer(server)
    }
  })

  void it('a remote polling client cannot crash the process with an error event that carries data', async () => {
    const server = await startServer()
    try {
      const sid = await connectPolling(server.port)
      await postPollingPacket(server.port, sid, '42["error",{"from":"remote"}]')
      await assertStillServing(server, 'polling error event with data')
    } finally {
      await stopServer(server)
    }
  })

  void it('a remote websocket client cannot crash the process with an error event', async () => {
    const server = await startServer()
    try {
      const ws = await connectWebSocket(server.port)
      ws.send('42["error"]')
      await assertStillServing(server, 'websocket error event')
      ws.terminate()
    } finally {
      await stopServer(server)
    }
  })

  void it('a remote websocket client cannot crash the process with a binary error event', async () => {
    const server = await startServer()
    try {
      const ws = await connectWebSocket(server.port)
      ws.send('451-["error",{"_placeholder":true,"num":0}]')
      ws.send(Buffer.from('hi'))
      await assertStillServing(server, 'websocket binary error event')
      ws.terminate()
    } finally {
      await stopServer(server)
    }
  })
})
