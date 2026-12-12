import { type Request, type Response } from 'express'

import logger from '../lib/logger'
import * as utils from '../lib/utils'
import { challenges } from '../data/datacache'
import * as challengeUtils from '../lib/challengeUtils'
import { web3WalletABI } from '../data/static/contractABIs'

const web3WalletAddress = '0x413744D59d31AFDC2889aeE602636177805Bd7b0'
const MAX_PENDING_WALLETS = 32
const PENDING_WALLET_TTL_MS = 30 * 60 * 1000
// Keyed by lowercased address; Map insertion order keeps the oldest entry first.
const walletsConnected = new Map<string, number>()
let isEventListenerCreated = false

function pruneExpiredWallets (now: number) {
  for (const [wallet, addedAt] of walletsConnected) {
    if (now - addedAt <= PENDING_WALLET_TTL_MS) break
    walletsConnected.delete(wallet)
  }
}

function rememberWallet (address: unknown) {
  if (typeof address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(address)) return
  const now = Date.now()
  pruneExpiredWallets(now)
  const key = address.toLowerCase()
  walletsConnected.delete(key)
  walletsConnected.set(key, now)
  while (walletsConnected.size > MAX_PENDING_WALLETS) {
    const oldest = walletsConnected.keys().next().value
    if (oldest === undefined) break
    walletsConnected.delete(oldest)
  }
}

function claimWallet (address: string) {
  pruneExpiredWallets(Date.now())
  return walletsConnected.delete(address.toLowerCase())
}

export function contractExploitListener () {
  return async (req: Request, res: Response) => {
    rememberWallet(req.body?.walletAddress)
    try {
      if (!isEventListenerCreated) {
        const { WebSocketProvider, Contract } = await import('ethers')
        const provider = new WebSocketProvider(`wss://eth-sepolia.g.alchemy.com/v2/${process.env.ALCHEMY_API_KEY ?? ''}`)
        provider.websocket.onerror = (error: any) => {
          logger.error(`WebSocket error (Contract Exploit Listener): ${error.message || error}`)
          isEventListenerCreated = false
        }
        const contract = new Contract(web3WalletAddress, web3WalletABI, provider as any)
        void contract.on('ContractExploited', (exploiter: string) => {
          if (claimWallet(exploiter)) {
            challengeUtils.solveIf(challenges.web3WalletChallenge, () => true)
          }
        })
        isEventListenerCreated = true
      }
      res.status(200).json({ success: true, message: 'Event Listener Created' })
    } catch (error) {
      res.status(500).json(utils.getErrorMessage(error))
    }
  }
}
