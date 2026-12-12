import { type Request, type Response } from 'express'
import { getAddress } from 'ethers/address'

import logger from '../lib/logger'
import * as utils from '../lib/utils'
import { challenges } from '../data/datacache'
import * as challengeUtils from '../lib/challengeUtils'
import { web3WalletABI } from '../data/static/contractABIs'
import { issueNonce, verifiedWallet } from '../lib/walletOwnership'

const web3WalletAddress = '0x413744D59d31AFDC2889aeE602636177805Bd7b0'
const walletsConnected = new Set<string>()
let isEventListenerCreated = false

export function walletExploitNonce () {
  return (req: Request, res: Response) => {
    res.status(200).json({ nonce: issueNonce('web3WalletChallenge') })
  }
}

export function contractExploitListener () {
  return async (req: Request, res: Response) => {
    const metamaskAddress = verifiedWallet('web3WalletChallenge', req.body)
    if (metamaskAddress !== null) {
      walletsConnected.add(metamaskAddress)
    }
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
          const exploiterAddress = getAddress(exploiter)
          if (walletsConnected.has(exploiterAddress)) {
            walletsConnected.delete(exploiterAddress)
            challengeUtils.solveIf(challenges.web3WalletChallenge, () => true)
          }
        })
        isEventListenerCreated = true
      }
      if (metamaskAddress === null) {
        res.status(200).json({ success: false, message: 'Wallet ownership could not be verified' })
        return
      }
      res.status(200).json({ success: true, message: 'Event Listener Created' })
    } catch (error) {
      res.status(500).json(utils.getErrorMessage(error))
    }
  }
}
