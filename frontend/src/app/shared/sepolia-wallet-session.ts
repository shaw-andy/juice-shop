/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { ethers } from 'ethers'

export const SEPOLIA_CHAIN_ID = 11155111
const SEPOLIA_CHAIN_ID_HEX = ethers.utils.hexValue(SEPOLIA_CHAIN_ID)

interface Eip1193Request {
  method: string
  params?: unknown[]
}

export interface Eip1193Provider {
  request: (args: Eip1193Request) => Promise<unknown>
}

export class WrongNetworkError extends Error {
  constructor () {
    super('Wallet is not connected to the Sepolia test network')
    this.name = 'WrongNetworkError'
  }
}

export class SepoliaWalletSession {
  private epoch = 0
  private grantedEpoch = -1

  get active (): boolean {
    return this.grantedEpoch === this.epoch
  }

  revoke (): number {
    return ++this.epoch
  }

  grant (ticket: number): boolean {
    if (ticket !== this.epoch) {
      return false
    }
    this.grantedEpoch = ticket
    return true
  }

  async signingProvider (ethereum: Eip1193Provider): Promise<ethers.providers.Web3Provider> {
    if (!this.active) {
      throw new WrongNetworkError()
    }
    const ticket = this.epoch
    const chainId = Number(await ethereum.request({ method: 'eth_chainId' }))
    if (ticket !== this.epoch) {
      throw new WrongNetworkError()
    }
    if (chainId !== SEPOLIA_CHAIN_ID) {
      this.revoke()
      throw new WrongNetworkError()
    }

    // The epoch check and the wallet request must stay in one synchronous step;
    // the explicit chainId makes the wallet itself reject a send if its chain
    // moved before a chainChanged event reached the page.
    const guarded: Eip1193Provider = {
      request: async (args: Eip1193Request) => {
        if (args.method !== 'eth_sendTransaction') {
          return await ethereum.request(args)
        }
        if (ticket !== this.epoch || !this.active) {
          throw new WrongNetworkError()
        }
        const [tx, ...rest] = args.params ?? []
        const transaction = { ...(tx as Record<string, unknown>) }
        if (transaction.chainId != null && Number(transaction.chainId) !== SEPOLIA_CHAIN_ID) {
          throw new WrongNetworkError()
        }
        transaction.chainId = SEPOLIA_CHAIN_ID_HEX
        return await ethereum.request({ method: args.method, params: [transaction, ...rest] })
      }
    }
    return new ethers.providers.Web3Provider(guarded, SEPOLIA_CHAIN_ID)
  }
}
