/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { io as ioClient, type Socket } from 'socket.io-client'

const repoRoot = fileURLToPath(new URL('../..', import.meta.url))
const serverScript = fileURLToPath(new URL('./helpers/socketPayloadCrashServer.ts', import.meta.url))

interface ShopProcess {
  child: ChildProcessWithoutNullStreams
  port: number
  output: () => string
}

function startShop (): Promise<ShopProcess> {
  const child = spawn(process.execPath, ['--import', 'tsx', serverScript], {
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

  const output = () => `${stdout}\n${stderr}`

  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`shop process did not listen\n${output()}`))
    }, 20000)
    const fail = (error: Error) => {
      clearTimeout(timer)
      reject(error)
    }
    child.on('exit', (code, signal) => {
      fail(new Error(`shop process exited before listening (${signal ?? code})\n${output()}`))
    })
    child.stdout.on('data', () => {
      const match = stdout.match(/READY (\d+)/)
      if (match == null) {
        return
      }
      clearTimeout(timer)
      child.removeAllListeners('exit')
      resolve({ child, port: Number(match[1]), output })
    })
  })
}

async function stopShop (shop: ShopProcess) {
  if (shop.child.exitCode != null || shop.child.signalCode != null) {
    return
  }
  shop.child.kill('SIGKILL')
  await new Promise((resolve) => {
    shop.child.once('exit', resolve)
  })
}

async function connectClient (port: number): Promise<Socket> {
  const socket = ioClient(`http://127.0.0.1:${port}`, {
    reconnection: false,
    timeout: 5000,
    transports: ['polling', 'websocket']
  })
  socket.on('error', () => {})
  socket.on('disconnect', () => {})
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error('socket connect timed out'))
    }, 5000)
    socket.on('connect', () => {
      clearTimeout(timer)
      resolve()
    })
    socket.on('connect_error', (error: Error) => {
      clearTimeout(timer)
      reject(error)
    })
  })
  return socket
}

async function expectShopStillServing (shop: ShopProcess, event: string, payload: unknown) {
  assert.equal(shop.child.exitCode, null, `shop process exited after ${event} with ${JSON.stringify(payload)}\n${shop.output()}`)
  assert.equal(shop.child.signalCode, null, `shop process was killed after ${event}`)
  const response = await fetch(`http://127.0.0.1:${shop.port}/`)
  assert.equal(response.status, 200)
}

async function withUntypedPayload (event: string, payload: unknown) {
  const shop = await startShop()
  let socket: Socket | undefined
  try {
    socket = await connectClient(shop.port)
    socket.emit(event, payload)
    await new Promise((resolve) => setTimeout(resolve, 750))
    await expectShopStillServing(shop, event, payload)
  } finally {
    socket?.close()
    await stopShop(shop)
  }
}

void describe('challenge socket payload process stability', () => {
  void it('stays up when verifyLocalXssChallenge receives a string', async () => {
    await withUntypedPayload('verifyLocalXssChallenge', 'plain search text')
  })

  void it('stays up when verifySvgInjectionChallenge receives a string', async () => {
    await withUntypedPayload('verifySvgInjectionChallenge', 'plain search text')
  })

  void it('stays up when verifyLocalXssChallenge receives a number', async () => {
    await withUntypedPayload('verifyLocalXssChallenge', 1)
  })

  void it('stays up when verifyLocalXssChallenge receives a plain object', async () => {
    await withUntypedPayload('verifyLocalXssChallenge', { unexpected: true })
  })

  void it('stays up when verifyLocalXssChallenge receives a boolean', async () => {
    await withUntypedPayload('verifyLocalXssChallenge', true)
  })

  void it('stays up when verifySvgInjectionChallenge receives a number', async () => {
    await withUntypedPayload('verifySvgInjectionChallenge', 1)
  })

  void it('stays up when verifySvgInjectionChallenge receives a plain object', async () => {
    await withUntypedPayload('verifySvgInjectionChallenge', { unexpected: true })
  })

  void it('stays up when verifySvgInjectionChallenge receives a boolean', async () => {
    await withUntypedPayload('verifySvgInjectionChallenge', true)
  })

  void it('stays up when verifySvgInjectionChallenge receives an array', async () => {
    await withUntypedPayload('verifySvgInjectionChallenge', ['not-a-string'])
  })
})
