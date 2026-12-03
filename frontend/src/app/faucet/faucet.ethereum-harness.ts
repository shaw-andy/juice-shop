/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

/**
 * EIP-1193 stand-in for window.ethereum.
 * Must be installed before faucet.component.ts is evaluated: that module
 * captures `window.ethereum` at load time for wallet_addEthereumChain.
 * Chain id answers and eth_sendTransaction both use `chainId`, which is the
 * chain the wallet would sign on. eth_chainId is not cached here.
 */

export const SEPOLIA_CHAIN_ID = 11155111
export const MAINNET_CHAIN_ID = 1
export const WALLET_ACCOUNT = '0x1111111111111111111111111111111111111111'

export interface RecordedTransaction {
  chainId: number
  tx: Record<string, string>
}

type AddChainMode = 'succeed' | 'reject' | 'hang'

class FakeEthereum {
  chainId = SEPOLIA_CHAIN_ID
  sent: RecordedTransaction[] = []
  addChainMode: AddChainMode = 'succeed'
  private readonly listeners = new Map<string, Set<(...args: unknown[]) => void>>()
  private addChainWait: { promise: Promise<null>, resolve: () => void } | null = null
  private txSerial = 0

  request = async ({ method, params }: { method: string, params?: unknown[] }) => {
    switch (method) {
      case 'eth_requestAccounts':
      case 'eth_accounts':
        return [WALLET_ACCOUNT]
      case 'eth_chainId':
        return '0x' + this.chainId.toString(16)
      case 'net_version':
        return String(this.chainId)
      case 'eth_getBalance':
      case 'eth_getTransactionCount':
        return method === 'eth_getBalance' ? '0xde0b6b3a7640000' : '0x0'
      case 'eth_blockNumber':
        return '0x2'
      case 'eth_estimateGas':
        return '0x030d40'
      case 'eth_gasPrice':
      case 'eth_maxPriorityFeePerGas':
        return '0x3b9aca00'
      case 'eth_feeHistory':
        return { baseFeePerGas: ['0x1', '0x1'], reward: [['0x1']], gasUsedRatio: [0.5], oldestBlock: '0x1' }
      case 'eth_call':
      case 'eth_getCode':
        return method === 'eth_getCode' ? '0x6000' : '0x' + '0'.repeat(64)
      case 'eth_sendTransaction':
        return this.recordSend(params?.[0] as Record<string, string>)
      case 'eth_getTransactionByHash':
        return this.minedTransaction(String(params?.[0]))
      case 'eth_getTransactionReceipt':
        return this.receipt(String(params?.[0]))
      case 'eth_getBlockByNumber':
      case 'eth_getBlockByHash':
        return { number: '0x2', hash: '0x' + '22'.repeat(32), timestamp: '0x1' }
      case 'wallet_switchEthereumChain':
        return null
      case 'wallet_addEthereumChain':
        return await this.addChain()
      default:
        throw new Error('Unexpected wallet request ' + method)
    }
  }

  on (event: string, listener: (...args: unknown[]) => void) {
    const bucket = this.listeners.get(event) ?? new Set()
    bucket.add(listener)
    this.listeners.set(event, bucket)
    return this
  }

  removeListener (event: string, listener: (...args: unknown[]) => void) {
    this.listeners.get(event)?.delete(listener)
    return this
  }

  removeAllListeners () {
    this.listeners.clear()
  }

  emit (event: string, ...args: unknown[]) {
    for (const listener of [...(this.listeners.get(event) ?? [])]) {
      listener(...args)
    }
  }

  rejectNextAddChain () {
    this.addChainMode = 'reject'
  }

  hangNextAddChain () {
    this.addChainMode = 'hang'
    let resolve: () => void = () => {}
    const promise = new Promise<null>((done) => {
      resolve = () => { done(null) }
    })
    this.addChainWait = { promise, resolve }
  }

  releaseAddChain () {
    this.addChainWait?.resolve()
    this.addChainWait = null
    this.addChainMode = 'succeed'
  }

  reset () {
    this.releaseAddChain()
    this.chainId = SEPOLIA_CHAIN_ID
    this.sent = []
    this.addChainMode = 'succeed'
    this.removeAllListeners()
  }

  private async addChain () {
    if (this.addChainMode === 'reject') {
      const error = new Error('User rejected the request.') as Error & { code: number }
      error.code = 4001
      throw error
    }
    if (this.addChainMode === 'hang' && this.addChainWait != null) {
      return await this.addChainWait.promise
    }
    return null
  }

  private recordSend (tx: Record<string, string>) {
    const hash = '0x' + (++this.txSerial).toString(16).padStart(64, '0')
    this.sent.push({ chainId: this.chainId, tx: { ...tx, hash } })
    return hash
  }

  private minedTransaction (hash: string) {
    const recorded = this.sent.find((entry) => entry.tx.hash === hash)
    const tx = recorded?.tx ?? {}
    return {
      hash,
      nonce: tx.nonce ?? '0x0',
      blockHash: '0x' + '22'.repeat(32),
      blockNumber: '0x1',
      transactionIndex: '0x0',
      from: tx.from ?? WALLET_ACCOUNT,
      to: tx.to ?? null,
      value: tx.value ?? '0x0',
      gas: tx.gas ?? '0x030d40',
      gasPrice: tx.gasPrice ?? '0x3b9aca00',
      input: tx.data ?? '0x',
      data: tx.data ?? '0x'
    }
  }

  private receipt (hash: string) {
    const recorded = this.sent.find((entry) => entry.tx.hash === hash)
    const tx = recorded?.tx ?? {}
    return {
      transactionHash: hash,
      transactionIndex: '0x0',
      blockHash: '0x' + '22'.repeat(32),
      blockNumber: '0x1',
      from: tx.from ?? WALLET_ACCOUNT,
      to: tx.to ?? null,
      cumulativeGasUsed: '0x030d40',
      gasUsed: '0x5208',
      contractAddress: null,
      logs: [],
      logsBloom: '0x' + '0'.repeat(512),
      status: '0x1'
    }
  }
}

export const wallet = new FakeEthereum()

Object.defineProperty(window, 'ethereum', {
  configurable: true,
  writable: true,
  value: wallet
})

window.localStorage.clear()
