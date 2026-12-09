/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * Bee token allowance overwrite. Fails while a spender can take an
 * outstanding allowance and then a later non-zero approve as well.
 * Passes once that second grant is rejected unless the holder cleared
 * the allowance with approve(0), and a live non-zero allowance cannot
 * be replaced in place.
 */

import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import fs from 'node:fs'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { ethers } from 'ethers'

const require = createRequire(import.meta.url)
const solc = require('solc')
const ganache = require('ganache')

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const UNIT = 10n ** 18n
// Same amount the honey-pot mint page approves and HoneyPotNFT.mintNFT spends.
const MINT_APPROVAL = 1000n * UNIT

let compiled

function compileBeeToken () {
  if (compiled != null) return compiled
  const sourcePath = path.join(repoRoot, 'data/static/web3-snippets/BEEToken.sol')
  const source = fs.readFileSync(sourcePath, 'utf8')
  const input = {
    language: 'Solidity',
    sources: {
      'BEEToken.sol': { content: source }
    },
    settings: {
      optimizer: { enabled: false, runs: 200 },
      outputSelection: {
        '*': {
          '*': ['abi', 'evm.bytecode.object']
        }
      }
    }
  }
  const output = JSON.parse(solc.compile(JSON.stringify(input), {
    import: (importPath) => {
      const file = path.join(repoRoot, 'node_modules', importPath)
      if (!fs.existsSync(file)) return { error: `File not found: ${importPath}` }
      return { contents: fs.readFileSync(file, 'utf8') }
    }
  }))
  const errors = (output.errors ?? []).filter((error) => error.severity === 'error')
  if (errors.length > 0) {
    throw new Error(errors.map((error) => error.formattedMessage).join('\n'))
  }
  const contract = output.contracts['BEEToken.sol'].BeeToken
  compiled = {
    abi: contract.abi,
    bytecode: '0x' + contract.evm.bytecode.object
  }
  return compiled
}

const MUTATING = new Set(['approve', 'transfer', 'transferFrom', 'increaseAllowance', 'decreaseAllowance'])

function withGas (token) {
  const rawConnect = token.connect.bind(token)
  token.connect = (signer) => {
    const contract = rawConnect(signer)
    return new Proxy(contract, {
      get (target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver)
        if (typeof value !== 'function' || !MUTATING.has(prop)) return value
        return (...args) => value.apply(target, [...args, { gasLimit: 1000000 }])
      }
    })
  }
  return token
}

async function send (txPromise) {
  const tx = await txPromise
  return await tx.wait()
}

async function deployFixture () {
  const artifact = compileBeeToken()
  const provider = new ethers.BrowserProvider(ganache.provider({
    logging: { quiet: true },
    chain: { hardfork: 'shanghai' },
    wallet: { totalAccounts: 4 }
  }))
  const owner = await provider.getSigner(0)
  const holder = await provider.getSigner(1)
  const spender = await provider.getSigner(2)
  const stranger = await provider.getSigner(3)
  const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, owner)
  const token = withGas(await factory.deploy())
  await token.waitForDeployment()
  await send(token.connect(owner).transfer(holder.address, MINT_APPROVAL * 4n))
  return { token, holder, spender, stranger }
}

describe('BeeToken allowance overwrite', () => {
  it('rejects replacing a live non-zero allowance with another non-zero allowance', async () => {
    const { token, holder, spender } = await deployFixture()
    const smaller = 100n * UNIT
    const larger = MINT_APPROVAL + 250n * UNIT

    await send(token.connect(holder).approve(spender.address, MINT_APPROVAL))

    await assert.rejects(() => send(token.connect(holder).approve(spender.address, smaller)))
    await assert.rejects(() => send(token.connect(holder).approve(spender.address, larger)))
    assert.equal(await token.allowance(holder.address, spender.address), MINT_APPROVAL)

    await send(token.connect(spender).transferFrom(holder.address, spender.address, MINT_APPROVAL))
    await assert.rejects(() => send(token.connect(spender).transferFrom(holder.address, spender.address, smaller)))
    assert.equal(await token.balanceOf(spender.address), MINT_APPROVAL)
  })

  it('does not leave a second allowance when a smaller approve is mined while the old one is outstanding', async () => {
    const { token, holder, spender } = await deployFixture()
    const replacement = 100n * UNIT

    await send(token.connect(holder).approve(spender.address, MINT_APPROVAL))
    // Holder's replacement, submitted against the still-outstanding mint allowance.
    await assert.rejects(() => send(token.connect(holder).approve(spender.address, replacement)))
    // Spender can take only the original allowance, not the replacement as well.
    await send(token.connect(spender).transferFrom(holder.address, spender.address, MINT_APPROVAL))
    await assert.rejects(() => send(token.connect(spender).transferFrom(holder.address, spender.address, replacement)))
    assert.equal(await token.balanceOf(spender.address), MINT_APPROVAL)
    assert.equal(await token.allowance(holder.address, spender.address), 0n)
  })

  it('still grants a fresh allowance from zero and after an explicit approve(0)', async () => {
    const { token, holder, spender } = await deployFixture()
    const replacement = 100n * UNIT

    await send(token.connect(holder).approve(spender.address, MINT_APPROVAL))
    assert.equal(await token.allowance(holder.address, spender.address), MINT_APPROVAL)

    await send(token.connect(holder).approve(spender.address, 0))
    assert.equal(await token.allowance(holder.address, spender.address), 0n)
    await assert.rejects(() => send(token.connect(spender).transferFrom(holder.address, spender.address, 1n)))

    await send(token.connect(holder).approve(spender.address, replacement))
    await send(token.connect(spender).transferFrom(holder.address, spender.address, replacement))
    assert.equal(await token.balanceOf(spender.address), replacement)
  })

  it('does not pay a front-runner the spent allowance plus a later non-zero approve', async () => {
    const { token, holder, spender, stranger } = await deployFixture()
    const smaller = 100n * UNIT

    await send(token.connect(holder).approve(spender.address, MINT_APPROVAL))
    // Spender moves the outstanding allowance before the holder's new approve is mined.
    await send(token.connect(spender).transferFrom(holder.address, spender.address, MINT_APPROVAL))
    let replacementGranted = false
    try {
      await send(token.connect(holder).approve(spender.address, smaller))
      replacementGranted = true
    } catch {
      // replacement rejected
    }
    if (replacementGranted) {
      await send(token.connect(spender).transferFrom(holder.address, spender.address, smaller))
    }
    assert.equal(
      await token.balanceOf(spender.address),
      MINT_APPROVAL,
      `front-run paid both allowances (replacementGranted=${replacementGranted})`
    )

    // Same race when the holder is raising the allowance instead of lowering it.
    await send(token.connect(holder).approve(stranger.address, smaller))
    await send(token.connect(stranger).transferFrom(holder.address, stranger.address, smaller))
    let raisedGranted = false
    try {
      await send(token.connect(holder).approve(stranger.address, MINT_APPROVAL))
      raisedGranted = true
    } catch {
      // replacement rejected
    }
    if (raisedGranted) {
      await send(token.connect(stranger).transferFrom(holder.address, stranger.address, MINT_APPROVAL))
    }
    assert.equal(await token.balanceOf(stranger.address), smaller)

    // The holder can grant a new allowance only by clearing it first.
    await send(token.connect(holder).approve(spender.address, 0))
    await send(token.connect(holder).approve(spender.address, smaller))
    await send(token.connect(spender).transferFrom(holder.address, spender.address, smaller))
    assert.equal(await token.balanceOf(spender.address), MINT_APPROVAL + smaller)
  })

  it('does not let a decreaseAllowance front-run pay the removed amount on top of the old one', async () => {
    const { token, holder, spender } = await deployFixture()
    const reduced = 100n * UNIT

    await send(token.connect(holder).approve(spender.address, MINT_APPROVAL))
    await send(token.connect(spender).transferFrom(holder.address, spender.address, MINT_APPROVAL))
    await assert.rejects(() => send(token.connect(holder).decreaseAllowance(spender.address, MINT_APPROVAL - reduced)))
    await assert.rejects(() => send(token.connect(spender).transferFrom(holder.address, spender.address, reduced)))
    assert.equal(await token.balanceOf(spender.address), MINT_APPROVAL)
  })

  it('does not let an increaseAllowance front-run pay more than the old allowance plus the delta', async () => {
    const { token, holder, spender } = await deployFixture()
    const added = 100n * UNIT

    await send(token.connect(holder).approve(spender.address, MINT_APPROVAL))
    await send(token.connect(spender).transferFrom(holder.address, spender.address, MINT_APPROVAL))
    await send(token.connect(holder).increaseAllowance(spender.address, added))
    await send(token.connect(spender).transferFrom(holder.address, spender.address, added))
    assert.equal(await token.balanceOf(spender.address), MINT_APPROVAL + added)
  })

  it('does not let an unapproved address spend the holder allowance', async () => {
    const { token, holder, spender, stranger } = await deployFixture()

    await send(token.connect(holder).approve(spender.address, MINT_APPROVAL))
    await assert.rejects(() => send(token.connect(stranger).transferFrom(holder.address, stranger.address, MINT_APPROVAL)))
    assert.equal(await token.balanceOf(stranger.address), 0n)
    assert.equal(await token.allowance(holder.address, spender.address), MINT_APPROVAL)
  })
})
