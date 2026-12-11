/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import http from 'node:http'
import path from 'node:path'

// append-field stores a[N] as an array index. N = 2^32-2 sets the array length
// to the maximum (2^32-1). A following a[] calls Array#push and throws
// RangeError: Invalid array length. multer 1.4.5-lts.2 does not catch that throw.
const oversizedIndex = String((2 ** 32) - 2)
const fieldNames = [`a[${oversizedIndex}]`, 'a[]']

const routes = [
  '/file-upload',
  '/profile/image/file',
  '/profile/image/url',
  '/rest/memories'
]

function multipartBody (boundary: string) {
  const parts = fieldNames.map((name) => {
    return `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n1`
  })
  return `${parts.join('\r\n')}\r\n--${boundary}--\r\n`
}

function httpRequest (port: number, method: string, urlPath: string, body?: string, headers?: Record<string, string>) {
  return awaitRequest(port, method, urlPath, body, headers)
}

function awaitRequest (port: number, method: string, urlPath: string, body?: string, headers?: Record<string, string>) {
  return new Promise<number>((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path: urlPath,
      headers
    }, (res) => {
      res.resume()
      res.on('end', () => { resolve(res.statusCode ?? 0) })
    })
    req.on('error', reject)
    req.setTimeout(10000, () => {
      req.destroy(new Error('request timed out'))
    })
    if (body !== undefined) req.end(body)
    else req.end()
  })
}

async function startApp (): Promise<{ child: ChildProcess, port: number, stderr: string }> {
  const stderrChunks: Buffer[] = []
  const child = spawn(process.execPath, [
    '--import', './test/api/helpers/test-env.mjs',
    '--import', 'tsx',
    path.resolve('test/api/helpers/listen-test-app.ts')
  ], {
    cwd: path.resolve(__dirname, '../..'),
    stdio: ['ignore', 'pipe', 'pipe']
  })
  child.stderr?.on('data', (chunk: Buffer) => { stderrChunks.push(chunk) })

  const port = await new Promise<number>((resolve, reject) => {
    let stdout = ''
    const timer = setTimeout(() => {
      reject(new Error(`test app did not listen\n${Buffer.concat(stderrChunks).toString().slice(-2000)}`))
    }, 60000)
    child.stdout?.on('data', (chunk: Buffer) => {
      stdout += chunk.toString()
      const match = stdout.match(/LISTENING (\d+)/)
      if (match !== null) {
        clearTimeout(timer)
        resolve(Number(match[1]))
      }
    })
    child.once('exit', (code, signal) => {
      clearTimeout(timer)
      reject(new Error(`test app exited before listening (${code ?? signal})\n${Buffer.concat(stderrChunks).toString().slice(-2000)}`))
    })
  })

  return {
    child,
    port,
    get stderr () { return Buffer.concat(stderrChunks).toString() }
  }
}

async function stopApp (child: ChildProcess) {
  if (child.exitCode !== null || child.signalCode !== null) return
  child.kill('SIGTERM')
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      resolve()
    }, 5000)
    child.once('exit', () => {
      clearTimeout(timer)
      resolve()
    })
  })
}

void describe('multipart field names do not terminate the process', { concurrency: 1 }, () => {
  for (const route of routes) {
    void it(`POST ${route} still serves requests after two crafted text field names`, async () => {
      const app = await startApp()
      try {
        const before = await httpRequest(app.port, 'GET', '/robots.txt')
        assert.equal(before, 200)

        const boundary = '----FieldNameBoundary'
        const body = multipartBody(boundary)
        let status: number
        try {
          status = await httpRequest(app.port, 'POST', route, body, {
            'content-type': `multipart/form-data; boundary=${boundary}`,
            'content-length': String(Buffer.byteLength(body))
          })
        } catch (err) {
          const exitCode = await exitCodeOf(app.child)
          assert.fail(`POST ${route} did not return a response (process exit ${exitCode}): ${(err as Error).message}\n${app.stderr.slice(-1500)}`)
        }

        assert.ok(status >= 400 && status < 600, `POST ${route} should reject the field names, got ${status}`)

        const after = await httpRequest(app.port, 'GET', '/robots.txt')
        assert.equal(after, 200)
        assert.equal(app.child.exitCode, null)
        assert.equal(app.child.signalCode, null)
      } finally {
        await stopApp(app.child)
      }
    }, { timeout: 90000 })
  }
})

async function exitCodeOf (child: ChildProcess) {
  if (child.exitCode !== null || child.signalCode !== null) return child.exitCode ?? child.signalCode
  return await new Promise((resolve) => {
    const timer = setTimeout(() => { resolve('still running') }, 2000)
    child.once('exit', (code, signal) => {
      clearTimeout(timer)
      resolve(code ?? signal)
    })
  })
}
