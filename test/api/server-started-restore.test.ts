/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import type { AddressInfo } from 'node:net'
import type { Request, Response } from 'express'
import { io as ioClient } from 'socket.io-client'
import registerWebsocketEvents from '../../lib/startup/registerWebsocketEvents'
import { challenges } from '../../data/datacache'
import { ChallengeModel } from '../../models/challenge'
import { continueCode, continueCodeFindIt, continueCodeFixIt } from '../../routes/continueCode'

const SERVER_STARTED = 'server started'

interface ContinueCookies {
  challenge: ChallengeModel
  progress: string
  findIt: string
  fixIt: string
}

interface OpenedClient {
  socket: ReturnType<typeof ioClient>
  connected: Promise<void>
  serverStarted: Promise<void>
}

let server: http.Server
let port: number
const clients: OpenedClient[] = []

function openClient (origin: string, transports?: string[]): OpenedClient {
  const socket = ioClient(`http://127.0.0.1:${port}`, {
    reconnection: false,
    forceNew: true,
    timeout: 5000,
    transports,
    extraHeaders: { Origin: origin }
  })
  let markStarted: () => void = () => {}
  let failStarted: (error: Error) => void = () => {}
  const serverStarted = new Promise<void>((resolve, reject) => {
    markStarted = resolve
    failStarted = reject
  })
  const timer = setTimeout(() => {
    failStarted(new Error(`server started was not delivered to the socket from ${origin}`))
  }, 2000)
  socket.on(SERVER_STARTED, () => {
    clearTimeout(timer)
    markStarted()
  })
  const connected = new Promise<void>((resolve, reject) => {
    socket.on('connect', () => {
      resolve()
    })
    socket.on('connect_error', (error: Error) => {
      clearTimeout(timer)
      failStarted(error)
      reject(error)
    })
  })
  const opened = { socket, connected, serverStarted }
  clients.push(opened)
  return opened
}

async function readContinueCode (handler: (req: Request, res: Response) => unknown): Promise<string> {
  let payload: { continueCode?: string } | undefined
  const res = {
    json (body: { continueCode?: string }) {
      payload = body
    }
  }
  await handler({} as Request, res as unknown as Response)
  assert.equal(typeof payload?.continueCode, 'string')
  return payload.continueCode as string
}

async function cookiesFor (challenge: ChallengeModel): Promise<ContinueCookies> {
  assert.equal(challenge.solved, false)
  assert.equal(challenge.codingChallengeStatus, 0)

  challenge.solved = true
  const progress = await readContinueCode(continueCode())
  challenge.solved = false
  await challenge.save()

  await ChallengeModel.update({ codingChallengeStatus: 1 }, { where: { id: challenge.id } })
  const findIt = await readContinueCode(continueCodeFindIt())
  await ChallengeModel.update({ codingChallengeStatus: 0 }, { where: { id: challenge.id } })

  await ChallengeModel.update({ codingChallengeStatus: 2 }, { where: { id: challenge.id } })
  const fixIt = await readContinueCode(continueCodeFixIt())
  await ChallengeModel.update({ codingChallengeStatus: 0 }, { where: { id: challenge.id } })

  await challenge.reload()
  assert.equal(challenge.solved, false)
  assert.equal(challenge.codingChallengeStatus, 0)
  return { challenge, progress, findIt, fixIt }
}

async function putApply (path: string, code: string) {
  const response = await fetch(`http://127.0.0.1:${port}${path}${encodeURIComponent(code)}`, { method: 'PUT' })
  assert.equal(response.status, 200)
  const body = await response.json() as { data?: string }
  assert.match(body.data ?? '', /solved challenges have been restored/)
}

async function restoreWhenServerStarted (client: OpenedClient, cookies: ContinueCookies) {
  await client.connected
  await client.serverStarted
  await putApply('/rest/continue-code/apply/', cookies.progress)
  await putApply('/rest/continue-code-findIt/apply/', cookies.findIt)
  await putApply('/rest/continue-code-fixIt/apply/', cookies.fixIt)

  const deadline = Date.now() + 3000
  let restored = false
  while (Date.now() < deadline) {
    await cookies.challenge.reload()
    restored = cookies.challenge.solved === true && cookies.challenge.codingChallengeStatus === 2
    if (restored) break
    await new Promise((resolve) => { setTimeout(resolve, 20) })
  }
  assert.equal(restored, true)
}

function satisfyStartupFileChecks () {
  const files = [
    'build/server.js',
    'frontend/dist/frontend/index.html',
    'frontend/dist/frontend/styles.css',
    'frontend/dist/frontend/main.js',
    'frontend/dist/frontend/polyfills.js',
    'frontend/dist/frontend/hacking-instructor-test.js'
  ]
  for (const relativePath of files) {
    const absolutePath = path.resolve(relativePath)
    fs.mkdirSync(path.dirname(absolutePath), { recursive: true })
    if (!fs.existsSync(absolutePath)) {
      fs.writeFileSync(absolutePath, '')
    }
  }
}

before(async () => {
  satisfyStartupFileChecks()
  const { createApp } = await import('../../server')
  const { app } = await createApp({ inMemoryDb: true })
  await new Promise<void>((resolve) => {
    server = http.createServer(app)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address() as AddressInfo
      port = address.port
      registerWebsocketEvents(server)
      resolve()
    })
  })
}, { timeout: 60000 })

after(async () => {
  for (const client of clients) {
    client.socket.disconnect()
  }
  if (server) {
    await new Promise<void>((resolve) => {
      server.close(() => { resolve() })
    })
  }
})

void describe('server started progress restore', () => {
  void it('restores continue codes for every unauthenticated socket, not only the first', async () => {
    const picked = Object.values(challenges).filter((challenge) => challenge?.id).slice(0, 4)
    assert.equal(picked.length, 4)
    const cookies = []
    for (const challenge of picked) {
      cookies.push(await cookiesFor(challenge))
    }

    const attacker = openClient('https://outside.example', ['websocket'])
    await attacker.connected
    assert.equal(attacker.socket.connected, true)

    const simultaneous = [
      openClient('http://127.0.0.1:' + port),
      openClient('https://second.example', ['websocket'])
    ]
    const whileFirstHeld = openClient('http://training.example', ['polling'])

    const heldResult = await Promise.allSettled([
      restoreWhenServerStarted(simultaneous[0], cookies[0]),
      restoreWhenServerStarted(simultaneous[1], cookies[1]),
      restoreWhenServerStarted(whileFirstHeld, cookies[2])
    ])

    attacker.socket.disconnect()
    simultaneous[0].socket.disconnect()
    simultaneous[1].socket.disconnect()
    whileFirstHeld.socket.disconnect()

    const afterRestartSignalConsumed = await Promise.allSettled([
      restoreWhenServerStarted(openClient('https://late.example', ['websocket']), cookies[3])
    ])

    const outcomes = [...heldResult, ...afterRestartSignalConsumed]
    const failures = outcomes.filter((outcome) => outcome.status === 'rejected')
    assert.equal(failures.length, 0, failures.map((outcome) => outcome.reason).join('\n'))
  })
})
