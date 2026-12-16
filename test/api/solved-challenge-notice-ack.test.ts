/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import type { Express } from 'express'
import * as http from 'http'
import { io as ioClient, type Socket } from 'socket.io-client'
import { createTestApp } from './helpers/setup'
import registerWebsocketEvents from '../../lib/startup/registerWebsocketEvents'
import * as challengeUtils from '../../lib/challengeUtils'
import { challenges, notifications } from '../../data/datacache'

const solvedChallengeKeys = ['scoreBoardChallenge', 'errorHandlingChallenge'] as const

interface SolvedNotice {
  key?: string
  flag?: string
}

let app: Express
let server: http.Server
let serverPort: number

before(async () => {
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

  for (const key of solvedChallengeKeys) {
    const challenge = challenges[key]
    assert.ok(challenge, `missing challenge ${key}`)
    await challengeUtils.solve(challenge)
  }
}, { timeout: 60000 })

after(() => {
  if (server) {
    server.close()
  }
})

const connectAndCollect = async () => {
  const notices: SolvedNotice[] = []
  const socket = ioClient(`http://127.0.0.1:${serverPort}`, {
    reconnection: false,
    forceNew: true,
    timeout: 5000
  })
  socket.on('challenge solved', (data: SolvedNotice) => {
    notices.push(data)
  })
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error('socket connect timed out'))
    }, 5000)
    socket.on('connect', () => {
      clearTimeout(timer)
      resolve()
    })
    socket.on('connect_error', (err: Error) => {
      clearTimeout(timer)
      reject(err)
    })
  })
  await new Promise((resolve) => setTimeout(resolve, 200))
  return { socket, notices }
}

const noticeByKey = (notices: SolvedNotice[], key: string) => {
  return notices.find((notice) => notice.key === key)
}

const waitForSharedNoticeRemoval = async (flag: string) => {
  const deadline = Date.now() + 1000
  while (Date.now() < deadline) {
    if (!notifications.some((notice) => notice.flag === flag)) {
      return
    }
    await new Promise((resolve) => setTimeout(resolve, 15))
  }
}

void describe('solved-challenge notice acknowledgement', () => {
  void it('an anonymous acknowledgement does not remove solved-challenge notices for a later connection', async () => {
    let attacker: Socket | undefined
    let laterPlayer: Socket | undefined
    try {
      const first = await connectAndCollect()
      attacker = first.socket
      assert.equal(attacker.connected, true)

      const issued = new Map<string, string>()
      for (const key of solvedChallengeKeys) {
        const notice = noticeByKey(first.notices, key)
        assert.ok(notice, `anonymous connection was not sent solved-challenge notice ${key}`)
        assert.equal(typeof notice.flag, 'string')
        assert.ok(notice.flag && notice.flag.length > 0)
        issued.set(key, notice.flag)
      }

      const acknowledgedKey = solvedChallengeKeys[0]
      const acknowledgedFlag = issued.get(acknowledgedKey)
      assert.ok(acknowledgedFlag)
      attacker.emit('notification received', acknowledgedFlag)
      await waitForSharedNoticeRemoval(acknowledgedFlag)

      const second = await connectAndCollect()
      laterPlayer = second.socket
      for (const key of solvedChallengeKeys) {
        const replayed = noticeByKey(second.notices, key)
        assert.ok(
          replayed,
          `later connection lost solved-challenge notice ${key} after an anonymous acknowledgement`
        )
        assert.equal(replayed.flag, issued.get(key))
      }
    } finally {
      attacker?.disconnect()
      laterPlayer?.disconnect()
    }
  }, { timeout: 20000 })
})
