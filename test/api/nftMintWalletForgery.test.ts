/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { registerHooks } from 'node:module'
import Module from 'node:module'
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { Contract } from 'ethers/contract'
import { Interface } from 'ethers/abi'
import { Wallet } from 'ethers/wallet'
import { nftABI, web3WalletABI } from '../../data/static/contractABIs'

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const childEnv = 'NFT_MINT_FORGERY_CHILD'

interface RecordedSubscription {
  filter: { address?: string, topics?: Array<string | null> }
  listener: (log: { address?: string, data: string, topics: string[] }) => void
}

const providerKey = '__juiceShopRecordedWeb3Providers'
const recordedProviders: FakeWebSocketProvider[] = (globalThis as any)[providerKey] ?? []
;(globalThis as any)[providerKey] = recordedProviders

class FakeWebSocketProvider {
  provider: FakeWebSocketProvider
  websocket: { onerror: ((error: unknown) => void) | null }
  subscriptions: RecordedSubscription[]

  constructor (_url?: string) {
    this.provider = this
    this.websocket = { onerror: null }
    this.subscriptions = []
    recordedProviders.push(this)
  }

  on (filter: RecordedSubscription['filter'], listener: RecordedSubscription['listener']) {
    this.subscriptions.push({ filter, listener })
    return Promise.resolve(this)
  }

  off () {
    return Promise.resolve(this)
  }
}

if (process.env[childEnv] !== '1') {
  void describe('NFT mint wallet ownership', () => {
    void it('runs the ownership spec in a fresh process', () => {
      const result = spawnSync(process.execPath, [
        '--import', './test/api/helpers/test-env.mjs',
        '--import', 'tsx',
        '--test',
        '--test-force-exit',
        'test/api/nftMintWalletForgery.test.ts'
      ], {
        cwd: repoRoot,
        env: { ...process.env, [childEnv]: '1' },
        encoding: 'utf8',
        timeout: 180000
      })
      const output = `${result.stdout ?? ''}\n${result.stderr ?? ''}`
      assert.equal(result.status, 0, output)
    })
  })
} else {
  const standIn = {
    WebSocketProvider: FakeWebSocketProvider,
    Contract,
    Interface
  }
  const originalRequire = Module.prototype.require
  Module.prototype.require = function (id: string) {
    if (id === 'ethers') {
      return standIn
    }
    return originalRequire.apply(this, arguments)
  }
  registerHooks({
    resolve (specifier, context, nextResolve) {
      if (specifier === 'ethers') {
        return {
          url: pathToFileURL(path.join(repoRoot, 'test/api/helpers/ethersStandIn.mjs')).href,
          shortCircuit: true
        }
      }
      return nextResolve(specifier, context)
    }
  })

  const nftInterface = new Interface(nftABI)
  const walletInterface = new Interface(web3WalletABI)

  void describe('unchecked wallet address challenge forgery', () => {
    let app: any
    let server: any
    let serverPort = 0
    let userAuthorization = ''
    let request: any
    let challenges: any

    // Ownership proof is an EIP-191 signature from the wallet over
    // `nftMintChallenge\n${nonce}\n${walletAddress}` or
    // `web3WalletChallenge\n${nonce}\n${walletAddress}`.
    // The nonce comes from GET /rest/web3/nftMintNonce or
    // GET /rest/web3/walletExploitNonce and must be unused.
    // The recovered signer must be the same address the handler acts on.
    const nftMintMessage = (nonce: string, walletAddress: string) => {
      return `nftMintChallenge\n${nonce}\n${walletAddress}`
    }

    const walletExploitMessage = (nonce: string, walletAddress: string) => {
      return `web3WalletChallenge\n${nonce}\n${walletAddress}`
    }

    async function flush () {
      await new Promise((resolve) => setImmediate(resolve))
      await new Promise((resolve) => setImmediate(resolve))
    }

    function topicOf (iface: Interface, eventName: string) {
      const fragment = iface.getEvent(eventName)
      if (fragment == null) {
        throw new Error(`missing event ${eventName}`)
      }
      return fragment.topicHash.toLowerCase()
    }

    async function waitForTopic (topic: string) {
      for (let attempt = 0; attempt < 50; attempt++) {
        const ready = recordedProviders.some((provider) => {
          return provider.subscriptions.some((sub) => String(sub.filter.topics?.[0]).toLowerCase() === topic)
        })
        if (ready) {
          return
        }
        await new Promise((resolve) => setTimeout(resolve, 20))
      }
      throw new Error(`event subscription missing for ${topic}`)
    }

    async function deliverEvent (iface: Interface, eventName: string, values: unknown[]) {
      const fragment = iface.getEvent(eventName)
      if (fragment == null) {
        throw new Error(`missing event ${eventName}`)
      }
      const encoded = iface.encodeEventLog(fragment, values)
      const topic = fragment.topicHash.toLowerCase()
      const subscription = recordedProviders.flatMap((provider) => provider.subscriptions).find((sub) => {
        return String(sub.filter.topics?.[0]).toLowerCase() === topic
      })
      assert.ok(subscription, `no subscriber for ${eventName}`)
      subscription.listener({
        address: typeof subscription.filter.address === 'string' ? subscription.filter.address : undefined,
        data: encoded.data,
        topics: encoded.topics
      })
      await flush()
      const decoded = iface.decodeEventLog(fragment, encoded.data, encoded.topics)
      return String(decoded[0])
    }

    function challengeByKey (body: { data?: Array<{ key?: string, solved?: boolean }> }, key: string) {
      return body.data?.find((challenge) => challenge.key === key)
    }

    async function openBystander (origin: string) {
      const { io: ioClient } = await import('socket.io-client')
      const socket = ioClient(`http://127.0.0.1:${serverPort}`, {
        reconnection: false,
        forceNew: true,
        transports: ['websocket'],
        extraHeaders: { Origin: origin }
      })
      const notices: Array<{ key?: string, flag?: string }> = []
      socket.on('challenge solved', (data: { key?: string, flag?: string }) => {
        notices.push({ key: data?.key, flag: data?.flag })
      })
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`bystander from ${origin} did not connect`)), 5000)
        socket.on('connect', () => {
          clearTimeout(timer)
          resolve()
        })
        socket.on('connect_error', (error: Error) => {
          clearTimeout(timer)
          reject(error)
        })
      })
      await flush()
      return { socket, notices }
    }

    before(async () => {
      const supertest = await import('supertest')
      request = supertest.default
      const http = await import('node:http')
      const { createTestApp } = await import('./helpers/setup')
      const { login } = await import('./helpers/auth')
      const datacache = await import('../../data/datacache')
      challenges = datacache.challenges
      const websocket = await import('../../lib/startup/registerWebsocketEvents')
      const result = await createTestApp()
      app = result.app
      await new Promise<void>((resolve) => {
        server = http.createServer(app)
        websocket.default(server)
        server.listen(0, '127.0.0.1', () => {
          const address = server.address()
          if (address != null && typeof address === 'object') {
            serverPort = address.port
          }
          resolve()
        })
      })
      const { token } = await login(app, {
        email: 'jim@juice-sh.op',
        password: 'ncc-1701'
      })
      userAuthorization = 'Bearer ' + token
    }, { timeout: 60000 })

    after(() => {
      if (server != null) {
        server.close()
      }
    })

    void it('does not solve the Honey Pot mint for a wallet the caller has not proven they control', async () => {
      const minter = Wallet.createRandom()
      const stranger = Wallet.createRandom()
      const shop = await openBystander('http://127.0.0.1:3000')
      const otherOrigin = await openBystander('http://evil.example')
      const listen = await request(app).get('/rest/web3/nftMintListen')
      assert.equal(listen.status, 200)
      assert.equal(listen.body.success, true)
      await waitForTopic(topicOf(nftInterface, 'NFTMinted'))
      const observedMinter = await deliverEvent(nftInterface, 'NFTMinted', [minter.address, 1])
      assert.equal(observedMinter.toLowerCase(), minter.address.toLowerCase())
      const shopBaseline = shop.notices.length
      const otherBaseline = otherOrigin.notices.length

      const anonymous = await request(app)
        .post('/rest/web3/walletNFTVerify')
        .send({ walletAddress: observedMinter })
      await new Promise((resolve) => setTimeout(resolve, 300))
      const anonymousNotices = shop.notices.slice(shopBaseline).concat(otherOrigin.notices.slice(otherBaseline))
        .filter((notice) => notice.key === 'nftMintChallenge')
      assert.equal(anonymous.status, 200)
      assert.equal(anonymous.body.success, false, `bystander notices ${anonymousNotices.length}`)
      assert.equal(challenges.nftMintChallenge.solved, false)
      assert.equal(anonymousNotices.length, 0)

      const asUser = await request(app)
        .post('/rest/web3/walletNFTVerify')
        .set('Authorization', userAuthorization)
        .send({ walletAddress: observedMinter })
      assert.equal(asUser.status, 200)
      assert.notEqual(asUser.body.success, true)
      assert.equal(challenges.nftMintChallenge.solved, false)

      const bogusNonce = '00000000000000000000000000000000'
      const mismatched = await request(app)
        .post('/rest/web3/walletNFTVerify')
        .send({
          walletAddress: observedMinter,
          address: stranger.address,
          nonce: bogusNonce,
          signature: await stranger.signMessage(nftMintMessage(bogusNonce, observedMinter))
        })
      assert.equal(mismatched.status, 200)
      assert.notEqual(mismatched.body.success, true)
      assert.equal(challenges.nftMintChallenge.solved, false)

      await new Promise((resolve) => setTimeout(resolve, 300))
      const forgedNotices = shop.notices.slice(shopBaseline).concat(otherOrigin.notices.slice(otherBaseline))
        .filter((notice) => notice.key === 'nftMintChallenge')
      assert.equal(forgedNotices.length, 0)

      const listed = await request(app).get('/api/Challenges')
      assert.equal(listed.status, 200)
      assert.equal(challengeByKey(listed.body, 'nftMintChallenge')?.solved, false)

      const nonceResponse = await request(app).get('/rest/web3/nftMintNonce')
      assert.equal(nonceResponse.status, 200)
      const nonce = nonceResponse.body.nonce
      assert.equal(typeof nonce, 'string')
      assert.equal(nonce.length >= 16, true)
      const signature = await minter.signMessage(nftMintMessage(nonce, observedMinter))
      const proven = await request(app)
        .post('/rest/web3/walletNFTVerify')
        .send({ walletAddress: observedMinter, nonce, signature })
      assert.equal(proven.status, 200)
      assert.equal(proven.body.success, true)
      assert.equal(challenges.nftMintChallenge.solved, true)
      await new Promise((resolve) => setTimeout(resolve, 300))
      const provenNotices = shop.notices.filter((notice) => notice.key === 'nftMintChallenge')
      assert.equal(provenNotices.length >= 1, true)
      assert.equal(typeof provenNotices[0].flag, 'string')
      assert.equal((provenNotices[0].flag ?? '').length > 0, true)

      shop.socket.disconnect()
      otherOrigin.socket.disconnect()
    })

    void it('does not solve wallet depletion for an address the caller has not proven they control', async () => {
      const exploiter = Wallet.createRandom()
      const stranger = Wallet.createRandom()
      const shop = await openBystander('http://127.0.0.1:3000')
      const shopBaseline = shop.notices.length

      const anonymous = await request(app)
        .post('/rest/web3/walletExploitAddress')
        .send({ walletAddress: exploiter.address })
      assert.equal(anonymous.status, 200)
      await waitForTopic(topicOf(walletInterface, 'ContractExploited'))
      const observedExploiter = await deliverEvent(walletInterface, 'ContractExploited', [exploiter.address])
      assert.equal(observedExploiter.toLowerCase(), exploiter.address.toLowerCase())
      await new Promise((resolve) => setTimeout(resolve, 300))
      const anonymousNotices = shop.notices.slice(shopBaseline).filter((notice) => notice.key === 'web3WalletChallenge')
      assert.equal(challenges.web3WalletChallenge.solved, false, `bystander notices ${anonymousNotices.length}`)
      assert.equal(anonymousNotices.length, 0)

      const asUser = await request(app)
        .post('/rest/web3/walletExploitAddress')
        .set('Authorization', userAuthorization)
        .send({ walletAddress: observedExploiter })
      assert.equal(asUser.status, 200)
      await deliverEvent(walletInterface, 'ContractExploited', [observedExploiter])
      assert.equal(challenges.web3WalletChallenge.solved, false)

      const bogusNonce = '00000000000000000000000000000000'
      const mismatched = await request(app)
        .post('/rest/web3/walletExploitAddress')
        .send({
          walletAddress: observedExploiter,
          address: stranger.address,
          nonce: bogusNonce,
          signature: await stranger.signMessage(walletExploitMessage(bogusNonce, observedExploiter))
        })
      assert.equal(mismatched.status, 200)
      await deliverEvent(walletInterface, 'ContractExploited', [observedExploiter])
      assert.equal(challenges.web3WalletChallenge.solved, false)

      await new Promise((resolve) => setTimeout(resolve, 300))
      const forgedNotices = shop.notices.slice(shopBaseline).filter((notice) => notice.key === 'web3WalletChallenge')
      assert.equal(forgedNotices.length, 0)

      const listed = await request(app).get('/api/Challenges')
      assert.equal(challengeByKey(listed.body, 'web3WalletChallenge')?.solved, false)

      const nonceResponse = await request(app).get('/rest/web3/walletExploitNonce')
      assert.equal(nonceResponse.status, 200)
      const nonce = nonceResponse.body.nonce
      assert.equal(typeof nonce, 'string')
      assert.equal(nonce.length >= 16, true)
      const signature = await exploiter.signMessage(walletExploitMessage(nonce, observedExploiter))
      const registered = await request(app)
        .post('/rest/web3/walletExploitAddress')
        .send({ walletAddress: observedExploiter, nonce, signature })
      assert.equal(registered.status, 200)
      assert.equal(challenges.web3WalletChallenge.solved, false)
      await deliverEvent(walletInterface, 'ContractExploited', [observedExploiter])
      assert.equal(challenges.web3WalletChallenge.solved, true)

      shop.socket.disconnect()
    })
  })
}
