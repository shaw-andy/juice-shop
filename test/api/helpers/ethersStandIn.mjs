import { Contract } from 'ethers/contract'
import { Interface } from 'ethers/abi'

const providerKey = '__juiceShopRecordedWeb3Providers'
const recordedProviders = globalThis[providerKey] ?? []
globalThis[providerKey] = recordedProviders

export class WebSocketProvider {
  constructor (_url) {
    this.provider = this
    this.websocket = { onerror: null }
    this.subscriptions = []
    recordedProviders.push(this)
  }

  on (filter, listener) {
    this.subscriptions.push({ filter, listener })
    return Promise.resolve(this)
  }

  off () {
    return Promise.resolve(this)
  }
}

export { Contract, Interface }
