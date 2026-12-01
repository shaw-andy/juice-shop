/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import http from 'node:http'
import net from 'node:net'
import path from 'node:path'
import { once } from 'node:events'

const repoRoot = path.resolve(__dirname, '../..')
const childScript = path.join(repoRoot, 'test/server/fixtures/websocket-upgrade-reset-server.ts')
// engine.io's default destroyUpgradeTimeout is 1000ms. The reset is sent
// before that timer fires, and the process must still be up afterwards.
const destroyUpgradeTimeoutMs = 1000

void describe('non-engine.io upgrade reset', () => {
  for (const requestPath of ['/', '/socket.io']) {
    void it(`stays up when a client upgrades ${requestPath} and resets before the destroy timeout`, async () => {
      await assertProcessSurvivesUpgradeReset(requestPath)
    }, { timeout: 20000 })
  }
})

async function assertProcessSurvivesUpgradeReset (requestPath: string) {
  const child = spawn(process.execPath, ['--import', 'tsx', childScript], {
    cwd: repoRoot,
    env: { ...process.env, NODE_ENV: 'test' },
    stdio: ['ignore', 'pipe', 'pipe']
  })
  let stdout = ''
  let stderr = ''
  child.stdout.setEncoding('utf8')
  child.stderr.setEncoding('utf8')
  child.stdout.on('data', (chunk: string) => {
    stdout += chunk
  })
  child.stderr.on('data', (chunk: string) => {
    stderr += chunk
  })

  try {
    const port = Number(await waitFor(child, () => {
      const match = stdout.match(/LISTENING (\d+)/)
      return match ? match[1] : undefined
    }, () => stderr))
    const client = net.connect(port, '127.0.0.1')
    await once(client, 'connect')
    client.write(upgradeRequest(requestPath))
    await waitFor(child, () => stdout.includes('UPGRADE\n') ? 'upgrade' : undefined, () => stderr)
    client.resetAndDestroy()

    await delay(destroyUpgradeTimeoutMs + 400)

    assert.equal(
      child.exitCode,
      null,
      `process exited ${child.exitCode} after upgrading ${requestPath}\n${stderr}`
    )
    assert.equal(await httpGet(port, '/'), 'ok')
  } finally {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL')
    }
  }
}

function upgradeRequest (requestPath: string) {
  return (
    `GET ${requestPath} HTTP/1.1\r\n` +
    'Host: 127.0.0.1\r\n' +
    'Connection: Upgrade\r\n' +
    'Upgrade: websocket\r\n' +
    'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n' +
    'Sec-WebSocket-Version: 13\r\n' +
    '\r\n'
  )
}

function waitFor (child: ChildProcess, read: () => string | undefined, stderr: () => string) {
  const stdout = child.stdout
  if (stdout === null) {
    return Promise.reject(new Error('server stdout is not piped'))
  }
  return new Promise<string>((resolve, reject) => {
    const onData = () => {
      const value = read()
      if (value !== undefined) {
        cleanup()
        resolve(value)
      }
    }
    const onExit = (code: number | null, signal: NodeJS.Signals | null) => {
      cleanup()
      reject(new Error(`server exited before the upgrade reset completed (${String(code ?? signal)})\n${stderr()}`))
    }
    const cleanup = () => {
      stdout.off('data', onData)
      child.off('exit', onExit)
    }
    stdout.on('data', onData)
    child.on('exit', onExit)
    onData()
  })
}

function httpGet (port: number, requestPath: string) {
  return new Promise<string>((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: requestPath }, (res) => {
      const chunks: Buffer[] = []
      res.on('data', (chunk: Buffer) => chunks.push(chunk))
      res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    })
    req.on('error', reject)
  })
}

function delay (ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}
