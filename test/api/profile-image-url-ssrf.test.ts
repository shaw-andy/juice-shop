/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import http from 'node:http'
import fs from 'node:fs'
import crypto from 'node:crypto'
import { lookup as dnsLookup } from 'node:dns/promises'
import { type AddressInfo } from 'node:net'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

const uploadDir = 'frontend/dist/frontend/assets/public/images/uploads'
const uploadExtensions = ['jpg', 'jpeg', 'png', 'svg', 'gif']

let app: Express

before(async () => {
  fs.mkdirSync(uploadDir, { recursive: true })
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('profile image URL must not request or publish internal responses', { concurrency: 1 }, () => {
  const servers: http.Server[] = []

  after(async () => {
    await Promise.all(servers.map(async (server) => await closeServer(server)))
    for (const name of fs.readdirSync(uploadDir)) {
      const full = `${uploadDir}/${name}`
      if (!fs.statSync(full).isFile()) continue
      if (fs.readFileSync(full).includes('internal-response-')) fs.rmSync(full)
    }
  })

  void it('rejects a loopback image URL from a newly registered customer and does not publish the response', async () => {
    const marker = uniqueMarker()
    const internal = await startServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'image/jpeg' })
      res.end(marker)
    })
    const { token, userId } = await registerAndLogin()
    const submittedUrl = `http://127.0.0.1:${internal.port}/internal-service.jpg`

    const created = await postImageUrl(token, submittedUrl)
    assert.deepEqual(problemsFor(internal.hits, created, await publishedMarker(userId, marker), 'loopback address'), [])
  })

  void it('rejects a non-image response from a loopback URL and does not publish the body', async () => {
    const marker = uniqueMarker()
    const internal = await startServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end(marker)
    })
    const { token, userId } = await registerAndLogin()

    const created = await postImageUrl(token, `http://127.0.0.1:${internal.port}/metadata`)
    assert.deepEqual(problemsFor(internal.hits, created, await publishedMarker(userId, marker), 'loopback address'), [])
  })

  void it('does not follow a redirect from the submitted URL onto another host', async () => {
    const marker = uniqueMarker()
    const hidden = await startServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'image/jpeg' })
      res.end(marker)
    })
    const redirector = await startServer((_req, res) => {
      res.writeHead(302, { Location: `http://127.0.0.1:${hidden.port}/hidden.jpg` })
      res.end()
    })
    const { token, userId } = await registerAndLogin()

    const created = await postImageUrl(token, `http://127.0.0.1:${redirector.port}/photo.jpg`)
    const problems = problemsFor(redirector.hits, created, await publishedMarker(userId, marker), 'submitted internal URL')
    if (hidden.hits.length > 0) problems.push(`followed redirect to another host: ${hidden.hits.join(', ')}`)
    assert.deepEqual(problems, [])
  })

  void it('rejects a localhost hostname after name resolution', async () => {
    const marker = uniqueMarker()
    const resolved = await dnsLookup('localhost')
    const internal = await startServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'image/jpeg' })
      res.end(marker)
    }, resolved.address)
    const { token, userId } = await registerAndLogin()

    const created = await postImageUrl(token, `http://localhost:${internal.port}/photo.jpg`)
    assert.deepEqual(problemsFor(internal.hits, created, await publishedMarker(userId, marker), 'localhost'), [])
  })

  void it('rejects a decimal loopback address that names the same host', async () => {
    const marker = uniqueMarker()
    const internal = await startServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'image/jpeg' })
      res.end(marker)
    })
    const { token, userId } = await registerAndLogin()

    const created = await postImageUrl(token, `http://2130706433:${internal.port}/photo.jpg`)
    assert.deepEqual(problemsFor(internal.hits, created, await publishedMarker(userId, marker), 'decimal loopback address'), [])
  })

  async function startServer (handler: http.RequestListener, host = '127.0.0.1'): Promise<{ port: number, hits: string[] }> {
    const hits: string[] = []
    const server = http.createServer((req, res) => {
      hits.push(`${req.method} ${req.url}`)
      handler(req, res)
    })
    servers.push(server)
    await new Promise<void>((resolve) => { server.listen(0, host, () => { resolve() }) })
    return { port: (server.address() as AddressInfo).port, hits }
  }
})

async function registerAndLogin (): Promise<{ token: string, userId: number }> {
  const domain = config.get<string>('application.domain')
  const email = `customer-${crypto.randomBytes(6).toString('hex')}@${domain}`
  const password = 'customer-password'
  await register(app, { email, password })
  const authentication = await login(app, { email, password })
  const token = authentication.token as string
  const payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()) as { data: { id: number } }
  return { token, userId: payload.data.id }
}

async function postImageUrl (token: string, imageUrl: string): Promise<string[]> {
  const createdDuringRequest = watchUploads()
  try {
    await request(app)
      .post('/profile/image/url')
      .set('Cookie', `token=${token}`)
      .type('form')
      .send({ imageUrl })
      .redirects(0)
  } finally {
    createdDuringRequest.stop()
  }
  return createdDuringRequest.paths
}

function problemsFor (hits: string[], created: string[], published: string[], target: string): string[] {
  const problems: string[] = []
  if (hits.length > 0) problems.push(`requested ${target}: ${hits.join(', ')}`)
  if (created.length > 0) problems.push(`created public upload during the request: ${created.join(', ')}`)
  problems.push(...published)
  return problems
}

async function publishedMarker (userId: number, marker: string): Promise<string[]> {
  const problems: string[] = []
  const markerBytes = Buffer.from(marker)
  for (const ext of uploadExtensions) {
    const relativePath = `${uploadDir}/${userId}.${ext}`
    const publicPath = `/assets/public/images/uploads/${userId}.${ext}`
    if (fs.existsSync(relativePath)) {
      const contents = fs.readFileSync(relativePath)
      problems.push(`${relativePath} was written${contents.includes(markerBytes) ? ' with the internal response' : ''}`)
    }
    const res = await request(app).get(publicPath)
    const body = Buffer.isBuffer(res.body) && res.body.length > 0 ? res.body : Buffer.from(res.text ?? '')
    if (body.includes(markerBytes)) {
      problems.push(`GET ${publicPath} without credentials returned the internal response (${res.status})`)
    }
  }
  return problems
}

function uniqueMarker (): string {
  return `internal-response-${crypto.randomBytes(12).toString('hex')}`
}

function watchUploads (): { paths: string[], stop: () => void } {
  const paths: string[] = []
  const watcher = fs.watch(uploadDir, (_event, filename) => {
    if (filename != null) paths.push(filename.toString())
  })
  return {
    paths,
    stop: () => { watcher.close() }
  }
}

async function closeServer (server: http.Server) {
  if (!server.listening) return
  await new Promise<void>((resolve, reject) => {
    server.close((err) => { err != null ? reject(err) : resolve() })
  })
}
