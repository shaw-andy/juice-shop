/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import { getAddress } from 'ethers/address'
import { verifyMessage } from 'ethers/hash'

export type OwnershipPurpose = 'nftMintChallenge' | 'web3WalletChallenge'

const NONCE_TTL_MS = 10 * 60 * 1000
const MAX_PENDING_NONCES = 1000
const pendingNonces = new Map<string, { purpose: OwnershipPurpose, expiresAt: number }>()

export function ownershipMessage (purpose: OwnershipPurpose, nonce: string, walletAddress: string) {
  return `${purpose}\n${nonce}\n${walletAddress}`
}

export function issueNonce (purpose: OwnershipPurpose) {
  const now = Date.now()
  for (const [nonce, entry] of pendingNonces) {
    if (entry.expiresAt <= now) pendingNonces.delete(nonce)
  }
  while (pendingNonces.size >= MAX_PENDING_NONCES) {
    const oldest = pendingNonces.keys().next().value
    if (oldest === undefined) break
    pendingNonces.delete(oldest)
  }
  const nonce = crypto.randomBytes(16).toString('hex')
  pendingNonces.set(nonce, { purpose, expiresAt: now + NONCE_TTL_MS })
  return nonce
}

// Returns the checksummed address of the wallet that signed a fresh nonce for this purpose, or null.
export function verifiedWallet (purpose: OwnershipPurpose, body: { walletAddress?: unknown, nonce?: unknown, signature?: unknown }): string | null {
  const { walletAddress, nonce, signature } = body ?? {}
  if (typeof walletAddress !== 'string' || typeof nonce !== 'string' || typeof signature !== 'string') {
    return null
  }
  const entry = pendingNonces.get(nonce)
  if (entry === undefined) return null
  pendingNonces.delete(nonce)
  if (entry.purpose !== purpose || entry.expiresAt <= Date.now()) return null
  try {
    const signer = verifyMessage(ownershipMessage(purpose, nonce, walletAddress), signature)
    return signer === getAddress(walletAddress) ? signer : null
  } catch {
    return null
  }
}
