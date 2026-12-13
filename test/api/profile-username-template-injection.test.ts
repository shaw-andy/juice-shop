/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express
const markers: string[] = []

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

after(() => {
  for (const marker of markers) {
    fs.rmSync(marker, { force: true })
  }
})

function profileUsernameIndent (): string {
  const templatePath = path.join(process.cwd(), 'views/userProfile.pug')
  if (!fs.existsSync(templatePath)) {
    return ''
  }
  const usernameLine = fs.readFileSync(templatePath, 'utf8').split('\n').find((line) => line.includes('_username_'))
  return usernameLine?.match(/^[ \t]*/)?.[0] ?? ''
}

function usernameWithShellBreakout (lineBreak: string): { username: string, marker: string } {
  const marker = path.join(os.tmpdir(), `profile-username-${process.pid}-${markers.length}`)
  markers.push(marker)
  fs.rmSync(marker, { force: true })
  const indent = profileUsernameIndent()
  const statement = `${indent}- process.getBuiltinModule('child_process').execFileSync('/bin/sh',['-c','touch "$1"','sh',${JSON.stringify(marker)}])`
  return { username: `Customer${lineBreak}${statement}`, marker }
}

async function registerCustomer (email: string, username?: string) {
  return await request(app)
    .post('/api/Users/')
    .set('content-type', 'application/json')
    .send({
      email,
      password: 'customer-pass',
      passwordRepeat: 'customer-pass',
      username
    })
}

async function openProfile (email: string) {
  const { token } = await login(app, { email, password: 'customer-pass' })
  return await request(app)
    .get('/profile')
    .set('Cookie', `token=${token}`)
}

void describe('profile username template injection', () => {
  for (const lineBreak of ['\n', '\r\n']) {
    const label = lineBreak === '\n' ? 'newline' : 'carriage return and newline'

    void it(`does not run a shell command from a ${label} saved through the profile update`, async () => {
      const email = `newline-profile-${lineBreak.length}-${Date.now()}@juice-sh.op`
      const registered = await registerCustomer(email)
      assert.equal(registered.status, 201)

      const { username, marker } = usernameWithShellBreakout(lineBreak)
      const { token } = await login(app, { email, password: 'customer-pass' })
      await request(app)
        .post('/profile')
        .set('Cookie', `token=${token}`)
        .type('form')
        .send({ username })
        .redirects(0)

      assert.equal(fs.existsSync(marker), false)

      await request(app)
        .get('/profile')
        .set('Cookie', `token=${token}`)

      assert.equal(fs.existsSync(marker), false)
    })
  }

  void it('does not run a shell command from a newline username saved at registration', async () => {
    const email = `newline-register-${Date.now()}@juice-sh.op`
    const { username, marker } = usernameWithShellBreakout('\n')
    await registerCustomer(email, username)

    assert.equal(fs.existsSync(marker), false)

    try {
      await openProfile(email)
    } catch {
      // Registration rejected the username before an account existed.
    }

    assert.equal(fs.existsSync(marker), false)
  })
})
