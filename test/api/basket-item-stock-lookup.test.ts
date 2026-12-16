/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { mkdir, writeFile, rm, access } from 'node:fs/promises'
import net from 'node:net'
import path from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

const projectRoot = path.resolve(import.meta.dirname, '../..')
const jsonHeaders = { 'content-type': 'application/json' }

const preconditionFiles = [
  'build/server.js',
  'frontend/dist/frontend/index.html',
  'frontend/dist/frontend/styles.css',
  'frontend/dist/frontend/main.js',
  'frontend/dist/frontend/polyfills.js',
  'frontend/dist/frontend/hacking-instructor-stub.js'
]

const createdPreconditionFiles: string[] = []

async function ensureStartupFiles () {
  await mkdir(path.join(projectRoot, 'logs'), { recursive: true })
  for (const relativePath of preconditionFiles) {
    const absolutePath = path.join(projectRoot, relativePath)
    try {
      await access(absolutePath)
    } catch {
      await mkdir(path.dirname(absolutePath), { recursive: true })
      await writeFile(absolutePath, '')
      createdPreconditionFiles.push(absolutePath)
    }
  }
}

async function freePort (): Promise<number> {
  return await new Promise((resolve, reject) => {
    const server = net.createServer()
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      const port = typeof address === 'object' && address !== null ? address.port : 0
      server.close(() => { resolve(port) })
    })
    server.on('error', reject)
  })
}

let shopLog = ''

function startShop (port: number): ChildProcess {
  shopLog = ''
  const child = spawn(process.execPath, ['--import', 'tsx', 'test/api/helpers/start-server.ts'], {
    cwd: projectRoot,
    env: {
      ...process.env,
      NODE_ENV: 'development',
      PORT: String(port)
    },
    stdio: ['ignore', 'pipe', 'pipe']
  })
  const record = (chunk: string) => {
    shopLog += chunk
  }
  child.stdout?.setEncoding('utf8')
  child.stderr?.setEncoding('utf8')
  child.stdout?.on('data', record)
  child.stderr?.on('data', record)
  return child
}

async function waitForListening (child: ChildProcess, port: number) {
  let output = ''
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`server did not listen on ${port}. output:\n${output}`))
    }, 90000)
    const onData = (chunk: string) => {
      output += chunk
      if (output.includes(`LISTENING ${port}`)) {
        clearTimeout(timer)
        resolve()
      }
    }
    child.stdout?.on('data', onData)
    child.stderr?.on('data', onData)
    child.once('exit', (code, signal) => {
      clearTimeout(timer)
      reject(new Error(`server exited before listening (${code ?? signal}). output:\n${output}`))
    })
  })
}

async function request (port: number, method: string, pathname: string, body?: string, token?: string) {
  const headers: Record<string, string> = { ...jsonHeaders }
  if (token !== undefined) {
    headers.authorization = 'Bearer ' + token
  }
  return await fetch(`http://127.0.0.1:${port}${pathname}`, {
    method,
    headers,
    body,
    signal: AbortSignal.timeout(20000)
  })
}

async function registerAndLogin (port: number, email: string) {
  const password = 'customer-password'
  const registered = await request(port, 'POST', '/api/Users', JSON.stringify({
    email,
    password
  }))
  assert.equal(registered.status, 201)
  const loggedIn = await request(port, 'POST', '/rest/user/login', JSON.stringify({
    email,
    password
  }))
  assert.equal(loggedIn.status, 200)
  const body = await loggedIn.json() as { authentication: { token: string, bid: number } }
  assert.equal(typeof body.authentication.token, 'string')
  assert.equal(typeof body.authentication.bid, 'number')
  return body.authentication
}

async function inStockProductId (port: number, token: string) {
  const quantities = await request(port, 'GET', '/api/Quantitys', undefined, token)
  assert.equal(quantities.status, 200)
  const body = await quantities.json() as { data: Array<{ ProductId: number, quantity: number }> }
  const available = body.data.find((row) => row.quantity >= 1)
  assert.ok(available)
  return available.ProductId
}

function basketItemBody (basketId: number, stockedProductId: number, storedProductId: number) {
  return JSON.stringify({
    ProductId: stockedProductId,
    BasketId: basketId,
    quantity: 1,
    nested: { ProductId: storedProductId }
  })
}

async function shopStillServes (port: number, child: ChildProcess) {
  await delay(300)
  assert.equal(child.exitCode, null, `shop process exited ${child.exitCode}\n${shopLog.slice(-2000)}`)
  assert.equal(child.signalCode, null)
  const catalog = await request(port, 'GET', '/api/Products')
  assert.equal(catalog.status, 200)
  await registerAndLogin(port, `still-open-${Date.now()}@example.test`)
}

async function updateLine (port: number, id: number, token: string) {
  try {
    return await request(port, 'PUT', '/api/BasketItems/' + id, JSON.stringify({ quantity: 1 }), token)
  } catch (error) {
    assert.fail(`cart update dropped the shop connection: ${(error as Error).message}\n${shopLog.slice(-2000)}`)
  }
}

void describe('cart stock lookup must not stop the shop', () => {
  let child: ChildProcess | undefined
  let port = 0

  before(async () => {
    await ensureStartupFiles()
    port = await freePort()
    child = startShop(port)
    await waitForListening(child, port)
  }, { timeout: 120000 })

  after(() => {
    child?.kill('SIGKILL')
  })

  void it('a customer can register and create a product that has no stock row', async () => {
    const auth = await registerAndLogin(port, `stock-lookup-${Date.now()}@example.test`)
    const stockedProductId = await inStockProductId(port, auth.token)
    const created = await request(port, 'POST', '/api/Products', JSON.stringify({
      name: 'Unstocked juice',
      description: 'Catalog product without a quantity row',
      price: 1.5,
      image: 'unstocked.jpg'
    }), auth.token)
    assert.equal(created.status, 201)
    const createdBody = await created.json() as { data: { id: number } }
    const added = await request(port, 'POST', '/api/BasketItems', basketItemBody(auth.bid, stockedProductId, createdBody.data.id), auth.token)
    if (added.status >= 200 && added.status < 300) {
      const addedBody = await added.json() as { data: { id: number } }
      const updated = await updateLine(port, addedBody.data.id, auth.token)
      assert.equal(typeof updated.status, 'number')
    } else {
      assert.ok(added.status >= 400)
    }
    assert.ok(child)
    await shopStillServes(port, child)
  })

  async function ensureShop () {
    if (child !== undefined && child.exitCode === null) {
      try {
        const probe = await request(port, 'GET', '/api/Products')
        if (probe.status === 200) {
          return
        }
      } catch {
        // The previous case stopped the process. Start a new one.
      }
    }
    child?.kill('SIGKILL')
    await delay(100)
    port = await freePort()
    child = startShop(port)
    await waitForListening(child, port)
  }

  void it('adding a line for a product with no stock row leaves the shop up', async () => {
    await ensureShop()
    assert.ok(child)
    const auth = await registerAndLogin(port, `stock-lookup-add-${Date.now()}@example.test`)
    const created = await request(port, 'POST', '/api/Products', JSON.stringify({
      name: 'Another unstocked juice',
      description: 'Catalog product without a quantity row',
      price: 2,
      image: 'unstocked-add.jpg'
    }), auth.token)
    assert.equal(created.status, 201)
    const createdBody = await created.json() as { data: { id: number } }
    const added = await request(port, 'POST', '/api/BasketItems', JSON.stringify({
      ProductId: createdBody.data.id,
      BasketId: auth.bid,
      quantity: 1
    }), auth.token)
    assert.equal(typeof added.status, 'number')
    await shopStillServes(port, child)
  })
})

after(async () => {
  for (const absolutePath of createdPreconditionFiles) {
    await rm(absolutePath, { force: true })
  }
})
