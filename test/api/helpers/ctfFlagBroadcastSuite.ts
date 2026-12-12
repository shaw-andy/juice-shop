/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import * as http from 'http'
import config from 'config'
import request from 'supertest'
import type { Express } from 'express'
import { io as ioClient, type Socket } from 'socket.io-client'
import { createTestApp } from './setup'
import registerWebsocketEvents from '../../../lib/startup/registerWebsocketEvents'
import * as challengeUtils from '../../../lib/challengeUtils'
import * as utils from '../../../lib/utils'
import { challenges, notifications } from '../../../data/datacache'

const ATTACKER_ORIGIN = 'https://attacker.example'
const PLACEHOLDER_CTF_KEY = 'placeholder-ctf-key-for-test'

interface CapturedEvent {
  name: string
  args: unknown[]
}

type ClientWithPackets = Socket & {
  onevent: (packet: { data?: unknown[] }) => void
}

function eventsContainFlag (events: CapturedEvent[], flag: string): boolean {
  return JSON.stringify(events).includes(flag)
}

async function settleBroadcast (events: CapturedEvent[], flag: string): Promise<void> {
  const deadline = Date.now() + 500
  while (Date.now() < deadline) {
    if (eventsContainFlag(events, flag)) return
    await new Promise((resolve) => setTimeout(resolve, 20))
  }
}

async function openBystander (port: number): Promise<{ socket: Socket, events: CapturedEvent[] }> {
  const events: CapturedEvent[] = []
  const socket = ioClient(`http://127.0.0.1:${port}`, {
    reconnection: false,
    forceNew: true,
    timeout: 5000,
    extraHeaders: { Origin: ATTACKER_ORIGIN }
  }) as ClientWithPackets
  const original = socket.onevent.bind(socket)
  socket.onevent = (packet) => {
    const data = packet.data ?? []
    events.push({ name: String(data[0]), args: data.slice(1) })
    original(packet)
  }
  await new Promise<void>((resolve, reject) => {
    socket.once('connect', () => { resolve() })
    socket.once('connect_error', (err: Error) => { reject(err) })
  })
  return { socket, events }
}

export function registerCtfFlagBroadcastTests (showFlagsInNotifications: boolean): void {
  void describe(`unauthenticated solved-challenge broadcasts (showFlagsInNotifications=${String(showFlagsInNotifications)})`, () => {
    let app: Express
    let server: http.Server
    let serverPort: number
    const openSockets: Socket[] = []

    before(async () => {
      assert.equal(config.get('ctf.showFlagsInNotifications'), showFlagsInNotifications)
      const result = await createTestApp()
      app = result.app
      await new Promise<void>((resolve) => {
        server = http.createServer(app)
        registerWebsocketEvents(server)
        server.listen(0, () => {
          const addr = server.address()
          if (addr && typeof addr === 'object') {
            serverPort = addr.port
          }
          resolve()
        })
      })
    }, { timeout: 60000 })

    after(() => {
      for (const socket of openSockets) {
        socket.disconnect()
      }
      const io = (global as { io?: { close: () => void } }).io
      if (io) io.close()
      if (server) server.close()
    })

    async function trackBystander (): Promise<{ socket: Socket, events: CapturedEvent[] }> {
      const bystander = await openBystander(serverPort)
      openSockets.push(bystander.socket)
      return bystander
    }

    function flagForScoreBoard (): string {
      const name = challenges.scoreBoardChallenge.name
      const flag = crypto.createHmac('sha1', PLACEHOLDER_CTF_KEY).update(name).digest('hex')
      assert.equal(utils.ctfFlag(name), flag)
      return flag
    }

    void it('does not include the flag when a bystander is connected during a solve', async () => {
      notifications.length = 0
      const bystander = await trackBystander()
      const flag = flagForScoreBoard()
      const challenge = challenges.scoreBoardChallenge
      challenge.solved = false

      await challengeUtils.solve(challenge)
      await settleBroadcast(bystander.events, flag)

      assert.equal(
        eventsContainFlag(bystander.events, flag),
        false,
        'unauthenticated socket received the CTF flag from the live solve broadcast'
      )
    })

    void it('does not include the flag when a bystander connects while the notice is still queued', async () => {
      notifications.length = 0
      const challenge = challenges.scoreBoardChallenge
      challenge.solved = false
      await challengeUtils.solve(challenge)

      const bystander = await trackBystander()
      const flag = flagForScoreBoard()
      await settleBroadcast(bystander.events, flag)

      assert.equal(
        eventsContainFlag(bystander.events, flag),
        false,
        'unauthenticated socket received the CTF flag from the queued notice replay'
      )
    })

    void it('does not include the flag when an unauthenticated client repeats a solved challenge', async () => {
      notifications.length = 0
      const challenge = challenges.scoreBoardChallenge
      challenge.solved = false
      await challengeUtils.solve(challenge)
      notifications.length = 0

      const bystander = await trackBystander()
      const flag = flagForScoreBoard()
      const res = await request(app)
        .get('/rest/repeat-notification')
        .query({ challenge: challenge.name })

      assert.equal(res.status, 200)
      await settleBroadcast(bystander.events, flag)

      assert.equal(
        eventsContainFlag(bystander.events, flag),
        false,
        'unauthenticated repeat-notification delivered the CTF flag'
      )
    })
  })
}
