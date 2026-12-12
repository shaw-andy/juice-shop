/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import http from 'node:http'
import path from 'node:path'
import { type AddressInfo } from 'node:net'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

const uploadDir = 'frontend/dist/frontend/assets/public/images/uploads'
const storageMarker = 'placeholder-session-token'
const scriptFlag = 'profile-image-svg-script-ran'
const scriptRanMarkup = `<title>${scriptFlag}</title>`
const scriptCapableType = /^(?:image\/svg\+xml|text\/html|application\/xhtml\+xml|text\/xml|application\/xml)(?:;|$)/i

let app: Express
let server: http.Server
let port: number
let mockServer: http.Server
let mockPort: number
let token: string
let userId: number
let email: string

function svgDocument (): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg">
<script>document.title = localStorage.getItem("token") === "${storageMarker}" ? "${scriptFlag}" : "profile-image-svg-script-idle"</script>
</svg>`
}

function uploadPath (name: string): string {
  return path.join(uploadDir, name)
}

function contentTypeOf (res: { headers: Record<string, string | string[] | undefined> }): string {
  const value = res.headers['content-type']
  return Array.isArray(value) ? value.join(';') : (value ?? '')
}

async function namesWrittenDuring (action: () => Promise<void>): Promise<string[]> {
  const names: string[] = []
  await fs.promises.mkdir(uploadDir, { recursive: true })
  const watcher = fs.watch(uploadDir, (_event, filename) => {
    if (filename != null) names.push(filename.toString())
  })
  try {
    await action()
    await new Promise((resolve) => setTimeout(resolve, 100))
  } finally {
    watcher.close()
  }
  return names
}

async function renderOnShopOrigin (targetPath: string): Promise<string> {
  const probeName = `svg-link-probe-${userId}.html`
  const probePath = path.resolve('frontend/dist/frontend', probeName)
  await fs.promises.mkdir(path.dirname(probePath), { recursive: true })
  await fs.promises.writeFile(probePath, `<!DOCTYPE html>
<meta charset="utf-8">
<title>probe</title>
<script>
localStorage.setItem("token", ${JSON.stringify(storageMarker)});
location.replace(${JSON.stringify(targetPath)});
</script>
`)
  const userDataDir = fs.mkdtempSync(path.join('/tmp', 'svg-link-chrome-'))
  try {
    return await new Promise((resolve, reject) => {
      const child = spawn('google-chrome', [
        '--headless=new',
        '--no-sandbox',
        '--disable-gpu',
        '--disable-dev-shm-usage',
        `--user-data-dir=${userDataDir}`,
        '--virtual-time-budget=3000',
        '--dump-dom',
        `http://127.0.0.1:${port}/${probeName}`
      ], { stdio: ['ignore', 'pipe', 'pipe'] })
      let out = ''
      let err = ''
      const timer = setTimeout(() => { child.kill('SIGKILL') }, 12000)
      child.stdout.on('data', (chunk: Buffer) => {
        out += chunk.toString()
        if (out.includes('</svg>') || out.includes('</html>')) child.kill('SIGKILL')
      })
      child.stderr.on('data', (chunk: Buffer) => { err += chunk.toString() })
      child.on('error', (error) => {
        clearTimeout(timer)
        reject(error)
      })
      child.on('close', (code) => {
        clearTimeout(timer)
        if (out === '' && code !== 0) {
          reject(new Error(`browser closed ${code}: ${err.slice(0, 400)}`))
          return
        }
        resolve(out)
      })
    })
  } finally {
    await fs.promises.rm(probePath, { force: true })
    await fs.promises.rm(userDataDir, { recursive: true, force: true })
  }
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  await fs.promises.mkdir(uploadDir, { recursive: true })
  server = http.createServer(app)
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve) })
  port = (server.address() as AddressInfo).port

  const domain = config.get<string>('application.domain')
  email = `svg-link-${Date.now()}@${domain}`
  const password = 'placeholder-password'
  await register(app, { email, password })
  const authentication = await login(app, { email, password })
  token = authentication.token
  userId = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()).data.id

  const jpeg = fs.readFileSync(path.resolve(__dirname, '../files/validProfileImage.jpg'))
  const svg = Buffer.from(svgDocument())
  mockServer = http.createServer((req, res) => {
    const url = req.url ?? ''
    if (url.includes('raster.jpg')) {
      res.statusCode = 200
      res.setHeader('Content-Type', 'image/jpeg')
      res.end(jpeg)
      return
    }
    res.statusCode = 200
    res.setHeader('Content-Type', 'image/svg+xml')
    res.end(svg)
  })
  await new Promise<void>((resolve) => { mockServer.listen(0, '127.0.0.1', resolve) })
  mockPort = (mockServer.address() as AddressInfo).port
}, { timeout: 60000 })

after(async () => {
  await new Promise<void>((resolve, reject) => {
    server.close((err) => { err != null ? reject(err) : resolve() })
  })
  await new Promise<void>((resolve, reject) => {
    mockServer.close((err) => { err != null ? reject(err) : resolve() })
  })
  for (const name of [`${userId}.svg`, `${userId}.jpg`, `${userId}.png`, 'svg-link-planted.svg']) {
    await fs.promises.rm(uploadPath(name), { force: true })
  }
})

void describe('profile image URL stored SVG', () => {
  void it('keeps a linked svg document from becoming a same-origin script', async () => {
    const whoami = await request(app)
      .get('/rest/user/whoami')
      .set('Cookie', `token=${token}`)
    assert.equal(whoami.status, 200)
    assert.equal(whoami.body?.user?.email, email)

    const filename = `${userId}.svg`
    const names = await namesWrittenDuring(async () => {
      await request(app)
        .post('/profile/image/url')
        .set('Cookie', `token=${token}`)
        .type('form')
        .send({ imageUrl: `http://127.0.0.1:${mockPort}/avatar.svg` })
        .redirects(0)
    })

    const rendered = await renderOnShopOrigin(`/assets/public/images/uploads/${filename}`)
    assert.ok(
      !rendered.includes(scriptRanMarkup),
      'opening the uploaded profile image must not run script on the shop origin or read browser storage'
    )
    assert.ok(!names.includes(filename), 'profile image handler must not create the svg upload')
    assert.equal(fs.existsSync(uploadPath(filename)), false)

    const served = await request(app).get(`/assets/public/images/uploads/${filename}`)
    const type = contentTypeOf(served)
    const servedScript = served.status === 200 && scriptCapableType.test(type) && served.text.includes('<script')
    assert.equal(servedScript, false)
  })

  void it('rejects an svg body when the image URL uses a raster extension', async () => {
    const filename = `${userId}.png`
    const names = await namesWrittenDuring(async () => {
      await request(app)
        .post('/profile/image/url')
        .set('Cookie', `token=${token}`)
        .type('form')
        .send({ imageUrl: `http://127.0.0.1:${mockPort}/avatar.png` })
        .redirects(0)
    })

    assert.ok(!names.includes(filename), 'non-raster bytes must not be written before the handler refuses them')
    assert.equal(fs.existsSync(uploadPath(filename)), false)
  })

  void it('still stores a sniffed raster image from a profile image URL', async () => {
    const filename = `${userId}.jpg`
    await request(app)
      .post('/profile/image/url')
      .set('Cookie', `token=${token}`)
      .type('form')
      .send({ imageUrl: `http://127.0.0.1:${mockPort}/raster.jpg` })
      .redirects(0)

    assert.equal(fs.existsSync(uploadPath(filename)), true)
    const served = await request(app).get(`/assets/public/images/uploads/${filename}`)
    assert.equal(served.status, 200)
    assert.match(contentTypeOf(served), /^image\/jpeg(?:;|$)/i)
    assert.equal(scriptCapableType.test(contentTypeOf(served)), false)
  })

  void it('serves an svg file already in uploads with a content type that cannot run script', async () => {
    const filename = 'svg-link-planted.svg'
    await fs.promises.writeFile(uploadPath(filename), svgDocument())

    const served = await request(app).get(`/assets/public/images/uploads/${filename}`)
    const type = contentTypeOf(served)
    assert.equal(scriptCapableType.test(type), false, `uploads content type was ${type}`)

    const rendered = await renderOnShopOrigin(`/assets/public/images/uploads/${filename}`)
    assert.ok(!rendered.includes(scriptRanMarkup), 'an uploads svg must not run script on the shop origin')
  })

  void it('does not store an svg document submitted as a profile image file', async () => {
    const filename = `${userId}.svg`
    await fs.promises.rm(uploadPath(filename), { force: true })
    const res = await request(app)
      .post('/profile/image/file')
      .set('Cookie', `token=${token}`)
      .attach('file', Buffer.from(svgDocument()), 'avatar.svg')

    assert.notEqual(res.status, 302)
    assert.equal(fs.existsSync(uploadPath(filename)), false)
    const served = await request(app).get(`/assets/public/images/uploads/${filename}`)
    const type = contentTypeOf(served)
    const servedScript = served.status === 200 && scriptCapableType.test(type) && served.text.includes('<script')
    assert.equal(servedScript, false)
  })
})
