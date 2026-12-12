/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import type { Express } from 'express'
import * as http from 'http'
import request from 'supertest'
import { io as ioClient, type Socket } from 'socket.io-client'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import registerWebsocketEvents from '../../lib/startup/registerWebsocketEvents'
import { challenges, notifications } from '../../data/datacache'
import { ctfFlag } from '../../lib/utils'
import { type ChallengeKey } from '../../models/challenge'

const FORGED_CHALLENGES = [
  'localXssChallenge',
  'xssBonusChallenge',
  'svgInjectionChallenge',
  'closeNotificationsChallenge'
] as const satisfies readonly ChallengeKey[]

const LOCAL_XSS_PROOF = '<iframe src="javascript:alert(`xss`)">'
const SVG_PROOF = '../../../redirect?to=https://cataas.com/cat?via=https://github.com/juice-shop/juice-shop'
const CLOSE_NOTIFICATIONS_PROOF = ['first-notice', 'second-notice']
const UNTRUSTED_ORIGIN = 'https://attacker.example'
const CUSTOMER_EMAIL = 'socket-customer@example.com'
const CUSTOMER_PASSWORD = 'placeholder-password'

let app: Express
let server: http.Server
let serverPort: number
let customerToken: string
let xssBonusProof = ''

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

  const configuration = await request(app).get('/rest/admin/application-configuration')
  assert.equal(configuration.status, 200)
  xssBonusProof = configuration.body?.config?.challenges?.xssBonusPayload
  assert.equal(typeof xssBonusProof, 'string')
  assert.ok(xssBonusProof.length > 0)

  await register(app, { email: CUSTOMER_EMAIL, password: CUSTOMER_PASSWORD })
  const authentication = await login(app, { email: CUSTOMER_EMAIL, password: CUSTOMER_PASSWORD })
  customerToken = authentication.token
  assert.equal(typeof customerToken, 'string')
}, { timeout: 60000 })

after(() => {
  if (server) {
    server.close()
  }
})

interface CapturedNotice {
  key: string
  carriedFlag: boolean
}

function connectClient (token?: string) {
  const headers: Record<string, string> = { Origin: UNTRUSTED_ORIGIN }
  if (token) {
    headers.Authorization = 'Bearer ' + token
  }
  const socket = ioClient(`http://127.0.0.1:${serverPort}`, {
    reconnection: false,
    forceNew: true,
    timeout: 5000,
    transports: ['websocket'],
    extraHeaders: headers,
    auth: token ? { token } : {}
  })
  return socket
}

async function waitUntilConnected (socket: Socket) {
  if (socket.connected) {
    return
  }
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error('socket connection was not accepted'))
    }, 5000)
    socket.once('connect', () => {
      clearTimeout(timer)
      resolve()
    })
    socket.once('connect_error', (error: Error) => {
      clearTimeout(timer)
      reject(error)
    })
  })
}

function trackNotices (socket: Socket, captured: CapturedNotice[]) {
  socket.on('challenge solved', (message: { key?: string, flag?: string, name?: string }) => {
    const key = typeof message?.key === 'string' ? message.key : ''
    const challenge = (challenges as Record<string, { name?: string }>)[key]
    const expectedFlag = challenge?.name ? ctfFlag(challenge.name) : ''
    captured.push({
      key,
      carriedFlag: typeof message?.flag === 'string' && message.flag.length > 0 && message.flag === expectedFlag
    })
  })
}

async function resetForgedChallenges () {
  for (const key of FORGED_CHALLENGES) {
    if (challenges[key].solved) {
      await challenges[key].update({ solved: false })
    }
  }
  for (let i = notifications.length - 1; i >= 0; i--) {
    if ((FORGED_CHALLENGES as readonly string[]).includes(notifications[i].key)) {
      notifications.splice(i, 1)
    }
  }
}

async function scoreboardSolved (key: ChallengeKey) {
  const res = await request(app).get('/api/Challenges')
  assert.equal(res.status, 200)
  const row = res.body.data.find((challenge: { key: string }) => challenge.key === key)
  assert.ok(row)
  return row.solved === true
}

async function settle (captured: CapturedNotice[], key: ChallengeKey) {
  const start = Date.now()
  while (Date.now() - start < 1500) {
    if (captured.some((notice) => notice.key === key && notice.carriedFlag)) {
      break
    }
    await new Promise((resolve) => setTimeout(resolve, 25))
  }
  await challenges[key].reload()
}

function assertNotForged (key: ChallengeKey, captured: CapturedNotice[], sharedSolved: boolean) {
  const notices = captured.filter((notice) => notice.key === key)
  assert.equal(challenges[key].solved, false)
  assert.equal(sharedSolved, false)
  assert.equal(notices.length, 0)
  assert.equal(notices.some((notice) => notice.carriedFlag), false)
}

void describe('unauthenticated socket challenge completion', () => {
  const sockets: Socket[] = []

  beforeEach(async () => {
    await resetForgedChallenges()
  })

  after(() => {
    for (const socket of sockets) {
      if (socket.connected) {
        socket.disconnect()
      }
    }
  })

  const cases: Array<{ event: string, key: ChallengeKey, payload: () => unknown }> = [
    {
      event: 'verifyLocalXssChallenge',
      key: 'localXssChallenge',
      payload: () => LOCAL_XSS_PROOF
    },
    {
      event: 'verifyLocalXssChallenge',
      key: 'xssBonusChallenge',
      payload: () => xssBonusProof
    },
    {
      event: 'verifySvgInjectionChallenge',
      key: 'svgInjectionChallenge',
      payload: () => SVG_PROOF
    },
    {
      event: 'verifyCloseNotificationsChallenge',
      key: 'closeNotificationsChallenge',
      payload: () => CLOSE_NOTIFICATIONS_PROOF
    }
  ]

  for (const challengeCase of cases) {
    void it(`does not solve ${challengeCase.key} or broadcast its flag when an anonymous client emits ${challengeCase.event}`, async () => {
      const captured: CapturedNotice[] = []
      const attacker = connectClient()
      const bystander = connectClient()
      sockets.push(attacker, bystander)
      trackNotices(attacker, captured)
      trackNotices(bystander, captured)
      await waitUntilConnected(attacker)
      await waitUntilConnected(bystander)

      attacker.emit(challengeCase.event, challengeCase.payload())
      await settle(captured, challengeCase.key)

      const lateCaptured: CapturedNotice[] = []
      const lateVisitor = connectClient()
      sockets.push(lateVisitor)
      trackNotices(lateVisitor, lateCaptured)
      await waitUntilConnected(lateVisitor)
      await settle(lateCaptured, challengeCase.key)

      const sharedSolved = await scoreboardSolved(challengeCase.key)
      assertNotForged(challengeCase.key, captured.concat(lateCaptured), sharedSolved)
    })
  }
})

void describe('authenticated socket challenge completion', () => {
  const sockets: Socket[] = []

  beforeEach(async () => {
    await resetForgedChallenges()
  })

  after(() => {
    for (const socket of sockets) {
      if (socket.connected) {
        socket.disconnect()
      }
    }
  })

  const cases: Array<{ event: string, key: ChallengeKey, payload: () => unknown }> = [
    {
      event: 'verifyLocalXssChallenge',
      key: 'localXssChallenge',
      payload: () => LOCAL_XSS_PROOF
    },
    {
      event: 'verifyLocalXssChallenge',
      key: 'xssBonusChallenge',
      payload: () => xssBonusProof
    },
    {
      event: 'verifySvgInjectionChallenge',
      key: 'svgInjectionChallenge',
      payload: () => SVG_PROOF
    },
    {
      event: 'verifyCloseNotificationsChallenge',
      key: 'closeNotificationsChallenge',
      payload: () => CLOSE_NOTIFICATIONS_PROOF
    }
  ]

  for (const challengeCase of cases) {
    void it(`does not solve ${challengeCase.key} or broadcast its flag when a customer emits ${challengeCase.event}`, async () => {
      const captured: CapturedNotice[] = []
      const attacker = connectClient(customerToken)
      const bystander = connectClient()
      sockets.push(attacker, bystander)
      trackNotices(attacker, captured)
      trackNotices(bystander, captured)
      await waitUntilConnected(attacker)
      await waitUntilConnected(bystander)

      attacker.emit(challengeCase.event, challengeCase.payload())
      await settle(captured, challengeCase.key)

      const sharedSolved = await scoreboardSolved(challengeCase.key)
      assertNotForged(challengeCase.key, captured, sharedSolved)
    })
  }
})
