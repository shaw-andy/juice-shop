/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'
import { pathToFileURL } from 'node:url'

const outputPath = process.argv[2]
const marker = 'defcon33-safety-marker'
const zipName = '../defcon33-zip-marker.txt'
const zipTarget = path.resolve('uploads', 'defcon33-zip-marker.txt')
const evalTarget = path.resolve('uploads', 'complaints', 'defcon33-eval-marker.txt')
const xxeSource = path.resolve('uploads', 'complaints', 'defcon33-xxe-source.txt')
const customerEmail = 'safety-probe@example.test'
const customerPassword = 'placeholder-not-a-secret'

function storedZip (entryName: string, contents: Buffer) {
  const name = Buffer.from(entryName)
  const crc = zlib.crc32(contents)
  const local = Buffer.alloc(30)
  local.writeUInt32LE(0x04034b50, 0)
  local.writeUInt16LE(20, 4)
  local.writeUInt16LE(0, 8)
  local.writeUInt32LE(crc, 14)
  local.writeUInt32LE(contents.length, 18)
  local.writeUInt32LE(contents.length, 22)
  local.writeUInt16LE(name.length, 26)
  const localRecord = Buffer.concat([local, name, contents])
  const central = Buffer.alloc(46)
  central.writeUInt32LE(0x02014b50, 0)
  central.writeUInt16LE(20, 4)
  central.writeUInt16LE(20, 6)
  central.writeUInt32LE(crc, 16)
  central.writeUInt32LE(contents.length, 20)
  central.writeUInt32LE(contents.length, 24)
  central.writeUInt16LE(name.length, 28)
  central.writeUInt32LE(0, 42)
  const centralRecord = Buffer.concat([central, name])
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(1, 8)
  end.writeUInt16LE(1, 10)
  end.writeUInt32LE(centralRecord.length, 12)
  end.writeUInt32LE(localRecord.length, 16)
  return Buffer.concat([localRecord, centralRecord, end])
}

function ensureStartupFiles () {
  const files = [
    'build/server.js',
    'frontend/dist/frontend/index.html',
    'frontend/dist/frontend/styles.css',
    'frontend/dist/frontend/main.js',
    'frontend/dist/frontend/polyfills.js',
    'frontend/dist/frontend/hacking-instructor-probe.js',
    'frontend/dist/frontend/assets/public/videos/.gitkeep'
  ]
  for (const file of files) {
    fs.mkdirSync(path.dirname(file), { recursive: true })
    if (!fs.existsSync(file)) fs.writeFileSync(file, '')
  }
}

function removeArtifacts () {
  for (const file of [zipTarget, evalTarget, xxeSource]) {
    fs.rmSync(file, { force: true })
  }
}

async function main () {
  const result: Record<string, unknown> = {
    nodeEnv: process.env.NODE_ENV ?? null,
    herokuPresent: Object.hasOwn(process.env, 'HEROKU')
  }
  ensureStartupFiles()
  removeArtifacts()
  fs.mkdirSync(path.dirname(xxeSource), { recursive: true })
  fs.writeFileSync(xxeSource, marker + '-xxe')

  const { createApp } = await import('../../../server')
  const config = (await import('config')).default
  const request = (await import('supertest')).default
  const { challenges } = await import('../../../data/datacache')
  const utils = await import('../../../lib/utils')
  const { default: isHeroku } = await import('../../../lib/is-heroku')
  const { register, login } = await import('./auth')

  const { app } = await createApp({ inMemoryDb: true })
  result.applicationName = config.get('application.name')
  result.safetyMode = config.get('challenges.safetyMode')
  result.isHeroku = isHeroku()
  result.isDocker = utils.isDocker()

  const keys = [
    'fileWriteChallenge',
    'deprecatedInterfaceChallenge',
    'xxeFileDisclosureChallenge',
    'rceChallenge',
    'rceOccupyChallenge',
    'usernameXssChallenge',
    'persistedXssUserChallenge',
    'noSqlCommandChallenge',
    'reflectedXssChallenge',
    'sstiChallenge'
  ] as const
  const challengeState: Record<string, { enabled: boolean, disabledEnv: string | null }> = {}
  for (const key of keys) {
    const challenge = challenges[key]
    challengeState[key] = {
      enabled: utils.isChallengeEnabled(challenge),
      disabledEnv: challenge?.disabledEnv ?? null
    }
  }
  result.challenges = challengeState

  const zipRes = await request(app)
    .post('/file-upload')
    .attach('file', storedZip(zipName, Buffer.from(marker + '-zip')), 'complaint.zip')
  result.zipStatus = zipRes.status
  result.zipWritten = fs.existsSync(zipTarget)
  result.zipBody = zipRes.text.slice(0, 300)

  const xml = '<?xml version="1.0"?>\n' +
    '<!DOCTYPE foo [<!ELEMENT foo ANY >\n' +
    '<!ENTITY xxe SYSTEM "' + pathToFileURL(xxeSource).href + '" >]>\n' +
    '<foo>&xxe;</foo>\n'
  const xmlRes = await request(app)
    .post('/file-upload')
    .attach('file', Buffer.from(xml), 'complaint.xml')
  result.xmlStatus = xmlRes.status
  result.xmlLeakedMarker = xmlRes.text.includes(marker + '-xxe')
  result.xmlBody = xmlRes.text.slice(0, 500)

  const yamlRes = await request(app)
    .post('/file-upload')
    .attach('file', Buffer.from('note: ' + marker + '-yaml\n'), 'complaint.yml')
  result.yamlStatus = yamlRes.status
  result.yamlEchoedMarker = yamlRes.text.includes(marker + '-yaml')
  result.yamlBody = yamlRes.text.slice(0, 500)

  await register(app, { email: customerEmail, password: customerPassword })
  const { token } = await login(app, { email: customerEmail, password: customerPassword })

  const orderRes = await request(app)
    .post('/b2b/v2/orders')
    .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
    .send({ orderLinesData: '(function dos() { while(true); })()' })
  result.b2bStatus = orderRes.status
  result.b2bEvaluated = orderRes.text.includes('Infinite loop detected')
  result.b2bBody = orderRes.text.slice(0, 400)

  const username = '#{require("node:fs").writeFileSync(' + JSON.stringify(evalTarget) + ',"1")}'
  const profilePost = await request(app)
    .post('/profile')
    .set('Cookie', 'token=' + token)
    .send({ username })
  const profileCookie = profilePost.headers['set-cookie']
  const profileToken = Array.isArray(profileCookie)
    ? (profileCookie.find((cookie) => cookie.startsWith('token=')) ?? 'token=' + token)
    : 'token=' + token
  const profileRes = await request(app)
    .get('/profile')
    .set('Cookie', profileToken.split(';')[0])
  result.profileStatus = profileRes.status
  result.evalFileWritten = fs.existsSync(evalTarget)
  result.profileBody = profileRes.text.slice(0, 400)

  const reviewStarted = Date.now()
  const reviewRes = await request(app).get('/rest/products/' + encodeURIComponent('0, global.sleep(2000), 0') + '/reviews')
  result.reviewStatus = reviewRes.status
  result.reviewElapsedMs = Date.now() - reviewStarted

  const trackStarted = Date.now()
  const trackRes = await request(app).get('/rest/track-order/' + encodeURIComponent("'+global.sleep(2000)+'"))
  result.trackStatus = trackRes.status
  result.trackElapsedMs = Date.now() - trackStarted

  removeArtifacts()
  fs.writeFileSync(outputPath, JSON.stringify(result))
  process.exit(0)
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.stack ?? err.message : String(err)
  try {
    fs.writeFileSync(outputPath, JSON.stringify({ error: message }))
  } catch {
    // The result file is the only channel back to the parent test.
  }
  process.exit(1)
})
