/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import zlib from 'node:zlib'
import path from 'node:path'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { register } from './helpers/auth'

let app: Express

const currentSecret = 'current-placeholder'
const nextSecret = 'next-placeholder'
const postCurrentSecret = 'post-current-placeholder'
const postNextSecret = 'post-next-placeholder'
const victimEmail = 'pwlog-victim@example.test'
const otherEmail = 'pwlog-other@example.test'
const flushMarker = 'log-flush-placeholder'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('change-password query secrets in access logs', { concurrency: false }, () => {
  void it('does not accept or disclose passwords from the change-password query string', async () => {
    await register(app, { email: victimEmail, password: currentSecret })
    await register(app, { email: otherEmail, password: currentSecret })
    const victimToken = await loginToken(victimEmail, currentSecret)
    const otherToken = await loginToken(otherEmail, currentSecret)

    const changed = await request(app)
      .get('/rest/user/change-password?current=' + currentSecret + '&new=' + nextSecret + '&repeat=' + nextSecret)
      .set(bearer(victimToken))

    await request(app).get('/rest/' + flushMarker)

    const accessLog = await waitForAccessLog(flushMarker)
    const logName = 'access.log.' + localIsoDate()
    const anonymousListing = await request(app).get('/support/logs')
    const anonymousFile = await request(app).get('/support/logs/' + logName)
    const otherFile = await request(app).get('/support/logs/' + logName).set(bearer(otherToken))
    const downloaded = [responseText(anonymousListing), responseText(anonymousFile), responseText(otherFile)].join('\n')

    const previousStillWorks = (await loginStatus(victimEmail, currentSecret)) === 200
    const capturedPasswordLogsIn = (await loginStatus(victimEmail, nextSecret)) === 200

    assert.deepEqual({
      queryAccepted: changed.status >= 200 && changed.status < 300,
      previousPasswordStillWorks: previousStillWorks,
      capturedPasswordLogsIn,
      secretWrittenToAccessLog: containsSecrets(accessLog, [currentSecret, nextSecret]),
      anonymousListingDenied: isDenied(anonymousListing.status),
      anonymousFileDenied: isDenied(anonymousFile.status),
      publicDownloadContainsSecret: containsSecrets(downloaded, [currentSecret, nextSecret])
    }, {
      queryAccepted: false,
      previousPasswordStillWorks: true,
      capturedPasswordLogsIn: false,
      secretWrittenToAccessLog: false,
      anonymousListingDenied: true,
      anonymousFileDenied: true,
      publicDownloadContainsSecret: false
    })
  })

  void it('accepts a password change from the request body without writing it to the access log', async () => {
    const email = 'pwlog-post@example.test'
    await register(app, { email, password: postCurrentSecret })
    const token = await loginToken(email, postCurrentSecret)

    const changed = await request(app)
      .post('/rest/user/change-password')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ current: postCurrentSecret, new: postNextSecret, repeat: postNextSecret })

    await request(app).get('/rest/' + flushMarker + '-post')
    const accessLog = await waitForAccessLog(flushMarker + '-post')
    const anonymousFile = await request(app).get('/support/logs/access.log.' + localIsoDate())

    assert.deepEqual({
      postStatus: changed.status,
      newPasswordLogsIn: (await loginStatus(email, postNextSecret)) === 200,
      secretWrittenToAccessLog: containsSecrets(accessLog + responseText(anonymousFile), [postCurrentSecret, postNextSecret])
    }, {
      postStatus: 200,
      newPasswordLogsIn: true,
      secretWrittenToAccessLog: false
    })
  })
})

function bearer (token: string) {
  return { Authorization: 'Bearer ' + token }
}

function responseText (res: { text?: string, body?: unknown }) {
  if (Buffer.isBuffer(res.body) && res.body.length > 1 && res.body[0] === 0x1f && res.body[1] === 0x8b) {
    return zlib.gunzipSync(res.body).toString('utf8')
  }
  if (Buffer.isBuffer(res.body) && res.body.length > 0) {
    return res.body.toString('utf8')
  }
  if (typeof res.text === 'string' && res.text.length > 0) {
    return res.text
  }
  if (typeof res.body === 'string') {
    return res.body
  }
  return ''
}

function isDenied (status: number) {
  return status === 401 || status === 403
}

function containsSecrets (text: string, secrets: string[]) {
  return secrets.some((secret) => text.includes(secret))
}

function localIsoDate () {
  const date = new Date()
  const month = String(date.getMonth() + 1).padStart(2, '0')
  const day = String(date.getDate()).padStart(2, '0')
  return date.getFullYear() + '-' + month + '-' + day
}

function readAccessLogFiles () {
  const dir = path.resolve('logs')
  if (!fs.existsSync(dir)) {
    return ''
  }
  return fs.readdirSync(dir)
    .filter((name) => name.startsWith('access.log'))
    .map((name) => fs.readFileSync(path.join(dir, name), 'utf8'))
    .join('\n')
}

async function waitForAccessLog (needle: string) {
  const started = Date.now()
  let latest = ''
  while (Date.now() - started < 3000) {
    latest = readAccessLogFiles()
    if (latest.includes(needle)) {
      return latest
    }
    await new Promise((resolve) => { setTimeout(resolve, 25) })
  }
  return latest
}

async function loginStatus (email: string, password: string) {
  const res = await request(app)
    .post('/rest/user/login')
    .set({ 'content-type': 'application/json' })
    .send({ email, password })
  return res.status
}

async function loginToken (email: string, password: string) {
  const res = await request(app)
    .post('/rest/user/login')
    .set({ 'content-type': 'application/json' })
    .send({ email, password })
  assert.equal(res.status, 200)
  return res.body.authentication.token as string
}
