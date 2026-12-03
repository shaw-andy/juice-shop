/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { ethers } from 'ethers'

export const SEPOLIA_CHAIN_ID = 11155111

export function sepoliaSigner (): ethers.providers.JsonRpcSigner {
  return new ethers.providers.Web3Provider(window.ethereum, SEPOLIA_CHAIN_ID).getSigner()
}

export async function sendOnSepolia (
  signer: ethers.providers.JsonRpcSigner,
  transaction: ethers.providers.TransactionRequest
): Promise<ethers.providers.TransactionResponse> {
  const walletChainId = ethers.BigNumber.from(await signer.provider.send('eth_chainId', [])).toNumber()
  if (walletChainId !== SEPOLIA_CHAIN_ID) {
    throw new Error('Wallet is not connected to the Sepolia test network')
  }
  // The wallet rejects a request whose chainId differs from its active chain,
  // so a network switch after the check above cannot redirect the transaction.
  return await signer.sendTransaction({ ...transaction, chainId: SEPOLIA_CHAIN_ID })
}
