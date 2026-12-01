/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { ChangeDetectorRef } from '@angular/core'
import { TestBed } from '@angular/core/testing'
import { ethers } from 'ethers'
import { KeysService } from '../Services/keys.service'
import { SnackBarHelperService } from '../Services/snack-bar-helper.service'

const SEPOLIA_CHAIN_ID = '0xaa36a7'
const MAINNET_CHAIN_ID = '0x1'
const ACCOUNT = '0x0000000000000000000000000000000000000001'
const GWEI_VALUE = 9

const payableAbi = [
  { type: 'constructor', stateMutability: 'payable', inputs: [] },
  {
    type: 'function',
    name: 'deposit',
    stateMutability: 'payable',
    inputs: [],
    outputs: []
  }
]

interface SentTransaction {
  method: string
  chainId: string
  value: string | null
}

interface HeldRequest {
  resolve: (value: unknown) => void
  reject: (reason?: unknown) => void
}

class WalletDouble {
  chainId = SEPOLIA_CHAIN_ID
  accountsMode: 'ok' | 'hang' | 'reject' = 'ok'
  switchChainBeforeSend = false
  sent: SentTransaction[] = []
  rpcs: string[] = []
  held: HeldRequest | null = null
  private switchedBeforeSend = false
  private listeners: Record<string, ((...args: unknown[]) => void)[]> = {}

  readonly provider = {
    request: async (args: { method: string, params?: unknown[] }) => this.request(args),
    on: (event: string, fn: (...args: unknown[]) => void) => this.addListener(event, fn),
    removeListener: (event: string, fn: (...args: unknown[]) => void) => this.removeListener(event, fn)
  }

  addListener (event: string, fn: (...args: unknown[]) => void) {
    this.listeners[event] = this.listeners[event] ?? []
    this.listeners[event].push(fn)
  }

  removeListener (event: string, fn: (...args: unknown[]) => void) {
    this.listeners[event] = (this.listeners[event] ?? []).filter(listener => listener !== fn)
  }

  dropListeners () {
    this.listeners = {}
  }

  releaseHeld () {
    const held = this.held
    this.held = null
    this.accountsMode = 'ok'
    if (held != null) {
      const error = new Error('User rejected the request.') as Error & { code: number }
      error.code = 4001
      held.reject(error)
    }
  }

  resetSwitch () {
    this.switchChainBeforeSend = false
    this.switchedBeforeSend = false
  }

  emit (event: string, ...args: unknown[]) {
    return Promise.all((this.listeners[event] ?? []).map(listener => Promise.resolve(listener(...args))))
  }

  private async request (args: { method: string, params?: unknown[] }) {
    this.rpcs.push(args.method)
    if (args.method === 'eth_requestAccounts' || args.method === 'eth_accounts') {
      if (args.method === 'eth_requestAccounts' && this.accountsMode === 'hang') {
        return await new Promise((resolve, reject) => {
          this.held = { resolve, reject }
        })
      }
      if (args.method === 'eth_requestAccounts' && this.accountsMode === 'reject') {
        const error = new Error('User rejected the request.') as Error & { code: number }
        error.code = 4001
        throw error
      }
      return [ACCOUNT]
    }
    if (args.method === 'eth_chainId') return this.chainId
    if (args.method === 'net_version') return String(parseInt(this.chainId, 16))
    if (args.method === 'eth_blockNumber') return '0x10'
    if (args.method === 'eth_gasPrice' || args.method === 'eth_maxPriorityFeePerGas') return '0x3b9aca00'
    if (args.method === 'eth_getBalance') return '0x3635c9adc5dea00000'
    if (args.method === 'eth_getTransactionCount' || args.method === 'eth_getCode') return args.method === 'eth_getCode' ? '0x' : '0x0'
    if (args.method === 'eth_call' || args.method === 'eth_getTransactionReceipt') return args.method === 'eth_call' ? '0x' : null
    if (args.method === 'eth_estimateGas') {
      // ethers reads the chain, then estimates gas, then submits. The wallet
      // switches during that gap, after those chain reads have already returned.
      if (this.switchChainBeforeSend && !this.switchedBeforeSend) {
        this.switchedBeforeSend = true
        this.chainId = MAINNET_CHAIN_ID
        void this.emit('chainChanged', MAINNET_CHAIN_ID)
      }
      return '0x5208'
    }
    if (args.method === 'wallet_addEthereumChain' || args.method === 'wallet_switchEthereumChain') return null
    if (args.method === 'eth_getTransactionByHash') {
      const hash = (args.params ?? [])[0]
      return {
        hash,
        nonce: '0x0',
        blockHash: null,
        blockNumber: null,
        transactionIndex: null,
        from: ACCOUNT,
        to: null,
        value: '0x0',
        gas: '0x5208',
        gasPrice: '0x3b9aca00',
        input: '0x00',
        v: '0x1b',
        r: '0x' + '1'.repeat(64),
        s: '0x' + '2'.repeat(64)
      }
    }
    if (args.method === 'eth_sendTransaction') {
      const tx = ((args.params ?? [])[0] ?? {}) as { value?: string }
      this.sent.push({
        method: args.method,
        chainId: this.chainId,
        value: tx.value ?? null
      })
      return '0x' + 'ab'.repeat(32)
    }
    throw new Error('unsupported wallet method ' + args.method)
  }
}

const wallet = new WalletDouble()
let Web3SandboxComponent: typeof import('./web3-sandbox.component').Web3SandboxComponent

function expectedValue () {
  return ethers.utils.hexValue(ethers.utils.parseUnits(String(GWEI_VALUE), 'gwei'))
}

function wrongNetworkSends () {
  return wallet.sent.filter(tx => tx.chainId !== SEPOLIA_CHAIN_ID)
}

async function untilSentOrSettled (action: Promise<unknown>) {
  const started = wallet.sent.length
  let settled = false
  const pending = action.then(() => { settled = true }, () => { settled = true })
  const deadline = Date.now() + 3000
  while (!settled && wallet.sent.length === started && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  await Promise.race([pending, Promise.resolve()])
}

describe('Web3SandboxComponent', () => {
  let component: InstanceType<typeof Web3SandboxComponent>

  beforeAll(async () => {
    window.localStorage.clear()
    Object.defineProperty(window, 'ethereum', {
      configurable: true,
      writable: true,
      value: wallet.provider
    })
    const imported = await import('./web3-sandbox.component')
    Web3SandboxComponent = imported.Web3SandboxComponent
    await new Promise(resolve => setTimeout(resolve, 0))
  })

  beforeEach(async () => {
    wallet.releaseHeld()
    wallet.dropListeners()
    wallet.chainId = SEPOLIA_CHAIN_ID
    wallet.accountsMode = 'ok'
    wallet.resetSwitch()
    wallet.sent = []
    wallet.rpcs = []
    wallet.held = null
    TestBed.configureTestingModule({
      providers: [
        { provide: SnackBarHelperService, useValue: { open () {} } },
        { provide: KeysService, useValue: {} },
        { provide: ChangeDetectorRef, useValue: { detectChanges () {} } }
      ]
    })
    component = TestBed.runInInjectionContext(() => new Web3SandboxComponent())
    const compiled = {
      PayableVault: { abi: payableAbi, evm: { bytecode: { object: '00' } } }
    }
    component.compiledContracts = compiled as unknown as typeof component.compiledContracts
    component.selectedContractName = 'PayableVault'
    component.commonGweiValue = GWEI_VALUE
    component.deployedContractAddress = '0x0000000000000000000000000000000000000002'
    component.ngOnInit()
    await vi.waitUntil(() => component.session === true)
  })

  afterEach(() => {
    wallet.releaseHeld()
    wallet.dropListeners()
    TestBed.resetTestingModule()
  })

  it('submits a valued deploy on Sepolia while that chain is still current', async () => {
    await untilSentOrSettled(component.deploySelectedContract())

    expect(wallet.sent).toEqual([
      { method: 'eth_sendTransaction', chainId: SEPOLIA_CHAIN_ID, value: expectedValue() }
    ])
  })

  it('submits a valued contract call on Sepolia while that chain is still current', async () => {
    await untilSentOrSettled(component.invokeFunction({
      name: 'deposit',
      inputs: [],
      outputs: [],
      stateMutability: 'payable',
      inputValues: ''
    }))

    expect(wallet.sent).toEqual([
      { method: 'eth_sendTransaction', chainId: SEPOLIA_CHAIN_ID, value: expectedValue() }
    ])
  })

  it('does not deploy on the wallet chain while a chain-change reconnect is in progress', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    wallet.accountsMode = 'hang'
    const reconnecting = wallet.emit('chainChanged', MAINNET_CHAIN_ID)
    await vi.waitUntil(() => wallet.held != null)
    const sessionDuringReconnect = component.session

    await untilSentOrSettled(component.deploySelectedContract())

    expect({ sessionDuringReconnect, sends: wrongNetworkSends() }).toEqual({
      sessionDuringReconnect: false,
      sends: []
    })
    wallet.releaseHeld()
    await reconnecting.catch(() => undefined)
  })

  it('does not invoke on the wallet chain while a chain-change reconnect is in progress', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    wallet.accountsMode = 'hang'
    const reconnecting = wallet.emit('chainChanged', MAINNET_CHAIN_ID)
    await vi.waitUntil(() => wallet.held != null)
    const sessionDuringReconnect = component.session

    await untilSentOrSettled(component.invokeFunction({
      name: 'deposit',
      inputs: [],
      outputs: [],
      stateMutability: 'payable',
      inputValues: ''
    }))

    expect({ sessionDuringReconnect, sends: wrongNetworkSends() }).toEqual({
      sessionDuringReconnect: false,
      sends: []
    })
    wallet.releaseHeld()
    await reconnecting.catch(() => undefined)
  })

  it('does not deploy after a dismissed chain-change reconnect', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    wallet.accountsMode = 'reject'
    await wallet.emit('chainChanged', MAINNET_CHAIN_ID)
    const sessionAfterDismiss = component.session

    await untilSentOrSettled(component.deploySelectedContract())

    expect({ sessionAfterDismiss, sends: wrongNetworkSends() }).toEqual({
      sessionAfterDismiss: false,
      sends: []
    })
  })

  it('does not invoke after a dismissed chain-change reconnect', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    wallet.accountsMode = 'reject'
    await wallet.emit('chainChanged', MAINNET_CHAIN_ID)
    const sessionAfterDismiss = component.session

    await untilSentOrSettled(component.invokeFunction({
      name: 'deposit',
      inputs: [],
      outputs: [],
      stateMutability: 'payable',
      inputValues: ''
    }))

    expect({ sessionAfterDismiss, sends: wrongNetworkSends() }).toEqual({
      sessionAfterDismiss: false,
      sends: []
    })
  })

  it('does not deploy a zero-value contract on the wallet chain after a dismissed reconnect', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    wallet.accountsMode = 'reject'
    component.commonGweiValue = 0
    await wallet.emit('chainChanged', MAINNET_CHAIN_ID)
    const sessionAfterDismiss = component.session

    await untilSentOrSettled(component.deploySelectedContract())

    expect({ sessionAfterDismiss, sends: wrongNetworkSends() }).toEqual({
      sessionAfterDismiss: false,
      sends: []
    })
  })

  it('does not invoke a zero-value call on the wallet chain after a dismissed reconnect', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    wallet.accountsMode = 'reject'
    component.commonGweiValue = 0
    await wallet.emit('chainChanged', MAINNET_CHAIN_ID)
    const sessionAfterDismiss = component.session

    await untilSentOrSettled(component.invokeFunction({
      name: 'deposit',
      inputs: [],
      outputs: [],
      stateMutability: 'nonpayable',
      inputValues: ''
    }))

    expect({ sessionAfterDismiss, sends: wrongNetworkSends() }).toEqual({
      sessionAfterDismiss: false,
      sends: []
    })
  })

  it('does not deploy when the chain changes after the pre-send chain read', async () => {
    wallet.switchChainBeforeSend = true

    await untilSentOrSettled(component.deploySelectedContract())

    expect(wrongNetworkSends()).toEqual([])
    expect(wallet.sent).toEqual([])
  })

  it('does not invoke when the chain changes after the pre-send chain read', async () => {
    wallet.switchChainBeforeSend = true

    await untilSentOrSettled(component.invokeFunction({
      name: 'deposit',
      inputs: [],
      outputs: [],
      stateMutability: 'payable',
      inputValues: ''
    }))

    expect(wrongNetworkSends()).toEqual([])
    expect(wallet.sent).toEqual([])
  })
})
