/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import './faucet.ethereum-harness'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { TranslateModule } from '@ngx-translate/core'
import { provideZoneChangeDetection } from '@angular/core'
import { of } from 'rxjs'
import { ethers } from 'ethers'

import { FaucetComponent } from './faucet.component'
import { KeysService } from '../Services/keys.service'
import { SnackBarHelperService } from '../Services/snack-bar-helper.service'
import { BeeFaucetABI, BeeTokenABI, nftABI } from '../../assets/public/ContractABIs'
import { MAINNET_CHAIN_ID, SEPOLIA_CHAIN_ID, wallet, type RecordedTransaction } from './faucet.ethereum-harness'

const BEE_FAUCET = '0x860e3616aD0E0dEDc23352891f3E10C4131EA5BC'
const BEE_TOKEN = '0x36435796Ca9be2bf150CE0dECc2D8Fab5C4d6E13'
const BEE_NFT = '0x41427790c94E7a592B17ad694eD9c06A02bb9C39'

const faucetInterface = new ethers.utils.Interface(BeeFaucetABI)
const tokenInterface = new ethers.utils.Interface(BeeTokenABI)
const nftInterface = new ethers.utils.Interface(nftABI)

describe('FaucetComponent wallet chain', () => {
  let component: FaucetComponent
  let fixture: ComponentFixture<FaucetComponent>

  beforeEach(async () => {
    wallet.reset()
    const keysService = {
      nftMintListen: () => of({}),
      checkNftMinted: () => of({ data: [{ solved: false }] }),
      verifyNFTWallet: () => of({ success: true, status: true })
    }

    await TestBed.configureTestingModule({
      imports: [TranslateModule.forRoot(), FaucetComponent],
      providers: [
        { provide: KeysService, useValue: keysService },
        { provide: SnackBarHelperService, useValue: { open: vi.fn() } },
        provideZoneChangeDetection()
      ]
    }).compileComponents()

    fixture = TestBed.createComponent(FaucetComponent)
    component = fixture.componentInstance
    component.ngOnInit()
    await waitFor(() => component.session, 'Sepolia session was not established')
  })

  afterEach(() => {
    wallet.releaseAddChain()
    fixture.destroy()
  })

  it('submits a faucet withdrawal on Sepolia while the session is current', async () => {
    wallet.sent = []
    await component.extractBEETokens(1)

    expect(describeSends(wallet.sent)).toEqual([
      { chainId: SEPOLIA_CHAIN_ID, action: 'withdraw(1)', to: BEE_FAUCET.toLowerCase() }
    ])
  })

  it('clears the session before a chain-change reconnect awaits the wallet', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    wallet.hangNextAddChain()

    const reconnect = component.handleChainChanged()
    expect(component.session).toBe(false)

    wallet.releaseAddChain()
    await reconnect
    expect(component.session).toBe(false)
  })

  it('keeps the session cleared when the wallet rejects switching back to Sepolia', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    wallet.rejectNextAddChain()

    await component.handleChainChanged()

    expect(component.session).toBe(false)
  })

  it('does not withdraw on the wallet chain when the Sepolia switch was rejected', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    wallet.rejectNextAddChain()
    await component.handleChainChanged()
    wallet.sent = []

    await component.extractBEETokens(1)

    expect(describeSends(wallet.sent)).toEqual([])
  })

  it('does not approve Bee tokens or mint when the Sepolia switch was rejected', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    wallet.rejectNextAddChain()
    await component.handleChainChanged()
    wallet.sent = []

    await component.mintNFT()

    expect(describeSends(wallet.sent)).toEqual([])
  })

  it('does not withdraw, approve, or mint while the chain-change reconnect is still in progress', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    wallet.hangNextAddChain()
    const reconnect = component.handleChainChanged()
    wallet.sent = []

    await component.extractBEETokens(1)
    await component.mintNFT()

    expect(describeSends(wallet.sent)).toEqual([])
    wallet.releaseAddChain()
    await reconnect
  })

  it('does not withdraw when the session flag is still set and every chain read is mainnet', async () => {
    // The flag was set on Sepolia. It is still the value a second lookup of
    // that flag would see. The wallet chain stays mainnet for the whole call.
    wallet.chainId = MAINNET_CHAIN_ID
    component.session = true
    wallet.sent = []

    await component.extractBEETokens(1)

    expect(describeSends(wallet.sent)).toEqual([])
    expect(wallet.chainId).toBe(MAINNET_CHAIN_ID)
  })

  it('does not approve the NFT or mint when the session flag is still set and the wallet is on mainnet', async () => {
    wallet.chainId = MAINNET_CHAIN_ID
    component.session = true
    wallet.sent = []

    await component.mintNFT()

    expect(describeSends(wallet.sent)).toEqual([])
    expect(wallet.chainId).toBe(MAINNET_CHAIN_ID)
  })
})

function describeSends (sent: RecordedTransaction[]) {
  return sent.map((entry) => {
    const to = (entry.tx.to ?? '').toLowerCase()
    return {
      chainId: entry.chainId,
      to,
      action: decodeAction(to, entry.tx.data ?? '0x')
    }
  })
}

function decodeAction (to: string, data: string) {
  try {
    if (to === BEE_FAUCET.toLowerCase()) {
      const parsed = faucetInterface.parseTransaction({ data })
      return parsed.name + '(' + parsed.args.map((arg) => arg.toString()).join(',') + ')'
    }
    if (to === BEE_TOKEN.toLowerCase()) {
      const parsed = tokenInterface.parseTransaction({ data })
      return parsed.name + '(' + parsed.args.map((arg) => arg.toString()).join(',') + ')'
    }
    if (to === BEE_NFT.toLowerCase()) {
      const parsed = nftInterface.parseTransaction({ data })
      return parsed.name + '()'
    }
  } catch {
    return data
  }
  return data
}

async function waitFor (ready: () => boolean, message: string) {
  const started = Date.now()
  while (!ready()) {
    if (Date.now() - started > 5000) throw new Error(message)
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
}
