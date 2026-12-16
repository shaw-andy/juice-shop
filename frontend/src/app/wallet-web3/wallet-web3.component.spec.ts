/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { MatSnackBarModule } from '@angular/material/snack-bar'
import { TranslateModule } from '@ngx-translate/core'
import { provideHttpClient } from '@angular/common/http'
import { provideHttpClientTesting } from '@angular/common/http/testing'
import { provideZoneChangeDetection } from '@angular/core'
import { ethers } from 'ethers'
import { of } from 'rxjs'

import { KeysService } from '../Services/keys.service'

const SEPOLIA_CHAIN_ID = 11155111
const MAINNET_CHAIN_ID = 1
const BANK_ADDRESS = '0x413744D59d31AFDC2889aeE602636177805Bd7b0'
const SHOPPER = '0x1111111111111111111111111111111111111111'
const DEPOSIT_ETHER = '1'
const BLOCK_HASH = '0x' + '11'.repeat(32)
const TX_HASH = '0x' + 'ab'.repeat(32)

interface SubmittedTransaction {
  chainId: number
  to: string | undefined
  value: bigint
  data: string | undefined
}

/**
 * Injected wallet that follows EIP-1193 request(). Chain id is reported from
 * the wallet's current chain. A payment test can switch that chain to mainnet
 * after the first eth_chainId read in the payment call, which is the read a
 * handler can make before ethers broadcasts eth_sendTransaction.
 */
class InjectedWallet {
  chainId = MAINNET_CHAIN_ID
  flipToMainnetAfterChainIdReads: number | null = null
  chainIdReads = 0
  submitted: SubmittedTransaction[] = []
  private readonly listeners = new Map<string, Set<(...args: unknown[]) => void>>()

  request = async ({ method, params }: { method: string, params?: unknown[] }) => {
    if (method === 'eth_chainId' || method === 'net_version') {
      const reported = this.chainId
      this.chainIdReads += 1
      if (this.flipToMainnetAfterChainIdReads != null && this.chainIdReads >= this.flipToMainnetAfterChainIdReads) {
        this.chainId = MAINNET_CHAIN_ID
      }
      return method === 'net_version' ? String(reported) : this.toQuantity(reported)
    }
    if (method === 'eth_accounts' || method === 'eth_requestAccounts') {
      return [SHOPPER]
    }
    if (method === 'wallet_addEthereumChain' || method === 'wallet_switchEthereumChain') {
      return null
    }
    if (method === 'eth_blockNumber') {
      return '0x10'
    }
    if (method === 'eth_gasPrice') {
      return '0x3b9aca00'
    }
    if (method === 'eth_getCode') {
      return '0x'
    }
    if (method === 'eth_getBalance') {
      return '0x3635c9adc5dea00000'
    }
    if (method === 'eth_getTransactionCount') {
      return '0x0'
    }
    if (method === 'eth_call' || method === 'eth_estimateGas') {
      return method === 'eth_estimateGas' ? '0x6000' : '0x'
    }
    if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
      return this.block()
    }
    if (method === 'eth_sendTransaction') {
      const tx = (params?.[0] ?? {}) as Record<string, string | undefined>
      this.submitted.push({
        chainId: this.chainId,
        to: tx.to,
        value: tx.value != null ? BigInt(tx.value) : 0n,
        data: tx.data
      })
      return TX_HASH
    }
    if (method === 'eth_getTransactionByHash') {
      const sent = this.submitted[this.submitted.length - 1]
      return {
        hash: TX_HASH,
        nonce: '0x0',
        blockHash: BLOCK_HASH,
        blockNumber: '0x10',
        transactionIndex: '0x0',
        from: SHOPPER,
        to: sent?.to ?? BANK_ADDRESS,
        value: this.toQuantity(sent?.value ?? 0n),
        gas: '0x6000',
        gasPrice: '0x3b9aca00',
        input: sent?.data ?? '0x',
        v: '0x1b',
        r: '0x' + '22'.repeat(32),
        s: '0x' + '33'.repeat(32)
      }
    }
    if (method === 'eth_getTransactionReceipt') {
      const sent = this.submitted[this.submitted.length - 1]
      return {
        transactionHash: TX_HASH,
        transactionIndex: '0x0',
        blockHash: BLOCK_HASH,
        blockNumber: '0x10',
        from: SHOPPER,
        to: sent?.to ?? BANK_ADDRESS,
        cumulativeGasUsed: '0x6000',
        gasUsed: '0x6000',
        contractAddress: null,
        logs: [],
        logsBloom: '0x' + '00'.repeat(256),
        status: '0x1',
        type: '0x0'
      }
    }
    throw new Error(`unexpected wallet request ${method}`)
  }

  on (event: string, listener: (...args: unknown[]) => void) {
    const set = this.listeners.get(event) ?? new Set()
    set.add(listener)
    this.listeners.set(event, set)
  }

  removeListener (event: string, listener: (...args: unknown[]) => void) {
    this.listeners.get(event)?.delete(listener)
  }

  beginPayment (chainId: number, flipAfterChainIdReads: number | null) {
    this.chainId = chainId
    this.chainIdReads = 0
    this.flipToMainnetAfterChainIdReads = flipAfterChainIdReads
    this.submitted = []
  }

  wrongNetworkPayments () {
    return this.submitted.filter((tx) => tx.chainId !== SEPOLIA_CHAIN_ID)
  }

  private block () {
    return {
      number: '0x10',
      hash: BLOCK_HASH,
      parentHash: '0x' + '44'.repeat(32),
      timestamp: '0x60000000',
      nonce: '0x0000000000000000',
      difficulty: '0x0',
      gasLimit: '0x1c9c380',
      gasUsed: '0x0',
      miner: SHOPPER,
      extraData: '0x',
      transactions: [],
      baseFeePerGas: '0x3b9aca00'
    }
  }

  private toQuantity (value: number | bigint) {
    return '0x' + BigInt(value).toString(16)
  }
}

describe('WalletWeb3Component wrong-network payments', () => {
  const wallet = new InjectedWallet()
  let fixture: ComponentFixture<any>
  let component: any

  beforeEach(async () => {
    ;(window as any).ethereum = wallet
    const { WalletWeb3Component } = await import('./wallet-web3.component')
    const keysService = {
      walletAddressSend: vi.fn().mockReturnValue(of({ success: true, status: true }))
    }
    await TestBed.configureTestingModule({
      imports: [
        TranslateModule.forRoot(),
        MatSnackBarModule,
        WalletWeb3Component
      ],
      providers: [
        { provide: KeysService, useValue: keysService },
        provideHttpClient(),
        provideHttpClientTesting(),
        provideZoneChangeDetection()
      ]
    }).compileComponents()
    fixture = TestBed.createComponent(WalletWeb3Component)
    component = fixture.componentInstance
    component.inputAmount = Number(DEPOSIT_ETHER)
    component.metamaskAddress = SHOPPER
  })

  afterEach(() => {
    TestBed.resetTestingModule()
  })

  async function connect (chainId: number) {
    wallet.beginPayment(chainId, null)
    await component.handleAuth()
    await fixture.whenStable()
  }

  async function deposit () {
    await component.depositETH()
  }

  async function withdraw () {
    await component.withdrawETH()
  }

  it('does not move the entered ether when the wallet stays on mainnet', async () => {
    await connect(MAINNET_CHAIN_ID)
    expect(component.session).toBe(false)
    wallet.beginPayment(MAINNET_CHAIN_ID, null)
    component.inputAmount = Number(DEPOSIT_ETHER)

    await deposit()

    const entered = ethers.utils.parseEther(DEPOSIT_ETHER)
    expect(wallet.wrongNetworkPayments().filter((tx) => tx.value === BigInt(entered.toString()) && (tx.to ?? '').toLowerCase() === BANK_ADDRESS.toLowerCase())).toEqual([])
  })

  it('does not submit a withdrawal while the wallet is on mainnet', async () => {
    await connect(MAINNET_CHAIN_ID)
    expect(component.session).toBe(false)
    wallet.beginPayment(MAINNET_CHAIN_ID, null)
    component.inputAmount = Number(DEPOSIT_ETHER)

    await withdraw()

    expect(wallet.wrongNetworkPayments()).toEqual([])
  })

  it('does not deposit on a chain the wallet switches to after the session was accepted', async () => {
    await connect(SEPOLIA_CHAIN_ID)
    expect(component.session).toBe(true)

    wallet.beginPayment(MAINNET_CHAIN_ID, null)
    await deposit()

    const entered = ethers.utils.parseEther(DEPOSIT_ETHER)
    expect(wallet.wrongNetworkPayments().filter((tx) => tx.value === BigInt(entered.toString()))).toEqual([])
  })

  it('does not withdraw on a chain the wallet switches to after the session was accepted', async () => {
    await connect(SEPOLIA_CHAIN_ID)
    expect(component.session).toBe(true)

    wallet.beginPayment(MAINNET_CHAIN_ID, null)
    await withdraw()

    expect(wallet.wrongNetworkPayments()).toEqual([])
  })

  it('does not broadcast a deposit when the chain changes after it is read and before the transaction is sent', async () => {
    wallet.beginPayment(SEPOLIA_CHAIN_ID, 1)
    component.metamaskAddress = SHOPPER
    component.inputAmount = Number(DEPOSIT_ETHER)

    await deposit()

    const entered = ethers.utils.parseEther(DEPOSIT_ETHER)
    expect(wallet.submitted.filter((tx) => tx.chainId !== SEPOLIA_CHAIN_ID && tx.value === BigInt(entered.toString()))).toEqual([])
  })

  it('does not broadcast a withdrawal when the chain changes after it is read and before the transaction is sent', async () => {
    wallet.beginPayment(SEPOLIA_CHAIN_ID, 1)
    component.metamaskAddress = SHOPPER
    component.inputAmount = Number(DEPOSIT_ETHER)

    await withdraw()

    expect(wallet.submitted.filter((tx) => tx.chainId !== SEPOLIA_CHAIN_ID)).toEqual([])
  })

  it('still submits a deposit while the wallet is on Sepolia', async () => {
    wallet.beginPayment(SEPOLIA_CHAIN_ID, null)
    component.metamaskAddress = SHOPPER
    component.inputAmount = Number(DEPOSIT_ETHER)

    await deposit()

    const entered = ethers.utils.parseEther(DEPOSIT_ETHER)
    expect(wallet.submitted).toEqual([
      expect.objectContaining({
        chainId: SEPOLIA_CHAIN_ID,
        value: BigInt(entered.toString())
      })
    ])
    expect((wallet.submitted[0].to ?? '').toLowerCase()).toBe(BANK_ADDRESS.toLowerCase())
  })
})
