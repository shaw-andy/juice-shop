import { type Request, type Response } from 'express'
import * as challengeUtils from '../lib/challengeUtils'
import * as utils from '../lib/utils'
import { challenges } from '../data/datacache'

interface WalletKeys {
  privateKey: string
  publicKey: string
  address: string
}

let walletKeys: Promise<WalletKeys> | undefined

async function deriveWalletKeys (): Promise<WalletKeys> {
  const { HDNodeWallet } = await import('ethers')
  const mnemonic = 'purpose betray marriage blame crunch monitor spin slide donate sport lift clutch'
  const mnemonicWallet = HDNodeWallet.fromPhrase(mnemonic)
  return { privateKey: mnemonicWallet.privateKey, publicKey: mnemonicWallet.publicKey, address: mnemonicWallet.address }
}

// Deriving the wallet runs a synchronous PBKDF2 that blocks the event loop, so it must happen only once
async function getWalletKeys (): Promise<WalletKeys> {
  walletKeys ??= deriveWalletKeys().catch((error: unknown) => {
    walletKeys = undefined
    throw error
  })
  return await walletKeys
}

export function checkKeys () {
  void getWalletKeys().catch(() => {})
  return async (req: Request, res: Response) => {
    try {
      const { privateKey, publicKey, address } = await getWalletKeys()
      challengeUtils.solveIf(challenges.nftUnlockChallenge, () => {
        return req.body.privateKey === privateKey
      })
      if (req.body.privateKey === privateKey) {
        res.status(200).json({ success: true, message: 'Challenge successfully solved', status: challenges.nftUnlockChallenge })
      } else {
        if (req.body.privateKey === address) {
          res.status(401).json({ success: false, message: 'Looks like you entered the public address of my ethereum wallet!', status: challenges.nftUnlockChallenge })
        } else if (req.body.privateKey === publicKey) {
          res.status(401).json({ success: false, message: 'Looks like you entered the public key of my ethereum wallet!', status: challenges.nftUnlockChallenge })
        } else {
          res.status(401).json({ success: false, message: 'Looks like you entered a non-Ethereum private key to access me.', status: challenges.nftUnlockChallenge })
        }
      }
    } catch (error) {
      res.status(500).json(utils.getErrorMessage(error))
    }
  }
}
export function nftUnlocked () {
  return (req: Request, res: Response) => {
    try {
      res.status(200).json({ status: challenges.nftUnlockChallenge.solved })
    } catch (error) {
      res.status(500).json(utils.getErrorMessage(error))
    }
  }
}
