/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { login } from './auth'
import { loadStaticUserData } from '../../../data/staticData'

const jsonHeader = { 'content-type': 'application/json' }

function unsaltedMd5Forms (password: string) {
  const digest = crypto.createHash('md5').update(password).digest()
  const hex = digest.toString('hex')
  return new Set([
    password,
    hex,
    hex.toUpperCase(),
    digest.toString('base64'),
    digest.toString('base64url')
  ])
}

function accountRevealsPassword (account: Record<string, unknown>, password: string) {
  const forms = unsaltedMd5Forms(password)
  return Object.values(account).some((value) => typeof value === 'string' && forms.has(value))
}

function accountsMatching (body: unknown, email: string) {
  const matches: Array<Record<string, unknown>> = []
  const visit = (value: unknown) => {
    if (!value || typeof value !== 'object') return
    if (Array.isArray(value)) {
      value.forEach(visit)
      return
    }
    const record = value as Record<string, unknown>
    if (record.email === email) matches.push(record)
    Object.values(record).forEach(visit)
  }
  visit(body)
  return matches
}

async function publicPhotoList (app: Express) {
  const res = await request(app).get('/rest/memories')
  if (res.status !== 200) {
    throw new Error('public photo list was not readable')
  }
  return res.body
}

export async function photoListSignsIn (app: Express, email: string, password: string) {
  const body = await publicPhotoList(app)
  const revealed = accountsMatching(body, email).some((account) => accountRevealsPassword(account, password))
  if (!revealed) return false
  const loginRes = await request(app)
    .post('/rest/user/login')
    .set(jsonHeader)
    .send({ email, password })
  return loginRes.status === 200 && typeof loginRes.body?.authentication?.token === 'string'
}

export async function sharePhoto (app: Express, email: string, password: string) {
  const { token } = await login(app, { email, password })
  const file = path.resolve(__dirname, '../../files/validProfileImage.jpg')
  const res = await request(app)
    .post('/rest/memories')
    .set('Authorization', 'Bearer ' + token)
    .attach('image', file, 'customer-photo.jpg')
    .field('caption', 'customer photo')
  if (res.status !== 200) {
    throw new Error('photo was not accepted')
  }
}

export function placeholderSecret () {
  return crypto.randomBytes(18).toString('base64url')
}

export function seededAccountEmail (user: { email: string, customDomain?: boolean }) {
  return user.customDomain ? user.email : `${user.email}@${config.get<string>('application.domain')}`
}

export async function seededPhotoAccountsThatSignIn (app: Express) {
  const body = await publicPhotoList(app)
  const users = await loadStaticUserData()
  const signedIn: string[] = []
  for (const user of users) {
    if (user.deletedFlag || user.totpSecret) continue
    const email = seededAccountEmail(user)
    const revealed = accountsMatching(body, email).some((account) => accountRevealsPassword(account, user.password))
    if (!revealed) continue
    const loginRes = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password: user.password })
    if (loginRes.status === 200 && typeof loginRes.body?.authentication?.token === 'string') {
      signedIn.push(email)
    }
  }
  return signedIn
}
