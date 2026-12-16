import { Component, ChangeDetectorRef, inject, OnInit, ChangeDetectionStrategy } from '@angular/core'
import { KeysService } from '../Services/keys.service'
import { SnackBarHelperService } from '../Services/snack-bar-helper.service'
import { web3WalletABI } from '../../assets/public/ContractABIs'
import { getDefaultProvider, ethers } from 'ethers'
import {
  createClient,
  connect,
  disconnect,
  getAccount,
  InjectedConnector
} from '@wagmi/core'
import { MatIconModule } from '@angular/material/icon'
import { FormsModule } from '@angular/forms'
import { MatInputModule } from '@angular/material/input'
import { MatFormFieldModule, MatLabel } from '@angular/material/form-field'
import { TranslateModule } from '@ngx-translate/core'

import { MatButtonModule } from '@angular/material/button'
import { MatCardModule } from '@angular/material/card'
const { ethereum } = window
const BankAddress = '0x413744D59d31AFDC2889aeE602636177805Bd7b0'
const SepoliaChainId = 11155111
// eslint-disable-next-line @typescript-eslint/no-unused-vars
const client = createClient({
  autoConnect: true,
  provider: getDefaultProvider()
})

@Component({
  changeDetection: ChangeDetectionStrategy.Eager,
  selector: 'app-wallet-web3',
  templateUrl: './wallet-web3.component.html',
  styleUrls: ['./wallet-web3.component.scss'],
  imports: [MatCardModule, MatButtonModule, TranslateModule, MatFormFieldModule, MatLabel, MatInputModule, FormsModule, MatIconModule]
})
export class WalletWeb3Component implements OnInit {
  private readonly keysService = inject(KeysService)
  private readonly snackBarHelperService = inject(SnackBarHelperService)
  private readonly changeDetectorRef = inject(ChangeDetectorRef)


  userData: object
  session = false
  walletBalance = '0'
  myBEEBalance = 0
  inputAmount: number = null
  successResponse = false
  mintButtonDisabled = true
  challengeSolved = false
  errorMessage = ''
  metamaskAddress = ''
  ngOnInit (): void {
    this.handleAuth()
    window.ethereum.on('chainChanged', this.handleChainChanged.bind(this))
  }

  async handleChainChanged () {
    this.session = false
    await this.handleAuth()
  }

  async depositETH () {
    try {
      const depositAmount = this.inputAmount.toString()
      const transaction = await this.sendBankTransaction(async (contract) =>
        await contract.populateTransaction.ethdeposit(this.metamaskAddress, {
          value: ethers.utils.parseEther(depositAmount)
        })
      )
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      const txConfirmation = await transaction.wait()
      this.getUserEthBalance()
    } catch (error) {
      this.errorMessage = error.message
    }
  }

  async withdrawETH () {
    try {
      const withdrawalAmount = this.inputAmount.toString()
      const transaction = await this.sendBankTransaction(async (contract) =>
        await contract.populateTransaction.withdraw(
          ethers.utils.parseEther(withdrawalAmount)
        )
      )
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      const txConfirmation = await transaction.wait()
      this.getUserEthBalance()
    } catch (error) {
      this.errorMessage = error.message
    }
  }

  // The wallet can switch networks at any moment, so the chain is checked right before
  // signing and the transaction carries the Sepolia chain id for the wallet to enforce.
  private async sendBankTransaction (populate: (contract: ethers.Contract) => Promise<ethers.PopulatedTransaction>) {
    await this.requireSepolia()
    const provider = new ethers.providers.Web3Provider(window.ethereum, SepoliaChainId)
    const signer = provider.getSigner()
    const contract = new ethers.Contract(BankAddress, web3WalletABI, signer)
    const transaction = await populate(contract)
    await this.requireSepolia()
    return await signer.sendTransaction({ ...transaction, chainId: SepoliaChainId })
  }

  private async requireSepolia () {
    const chainId = await window.ethereum.request({ method: 'eth_chainId' })
    if (Number(chainId) !== SepoliaChainId) {
      this.session = false
      this.snackBarHelperService.open('PLEASE_CONNECT_TO_SEPOLIA_NETWORK', 'errorBar')
      throw new Error('Wallet is not connected to the Sepolia test network')
    }
  }

  async getUserEthBalance () {
    try {
      const provider = new ethers.providers.Web3Provider(window.ethereum)
      const signer = provider.getSigner()
      const contract = new ethers.Contract(BankAddress, web3WalletABI, signer)
      const userBalance = await contract.balanceOf(this.metamaskAddress)
      const formattedBalance = ethers.utils.formatEther(userBalance)
      this.walletBalance = formattedBalance
    } catch (error) {
      this.errorMessage = error.message
    }
  }

  async handleAuth () {
    try {
      const { isConnected } = getAccount()

      if (isConnected) {
        await disconnect()
      }
      if (!window.ethereum) {
        this.snackBarHelperService.open('PLEASE_INSTALL_WEB3_WALLET', 'errorBar')
        return
      }

      const provider = await connect({ connector: new InjectedConnector() })
      this.metamaskAddress = provider.account
      this.keysService.walletAddressSend(this.metamaskAddress).subscribe(
        {
          next: (response) => {
            if (response.success) {
              this.successResponse = response.status
              this.mintButtonDisabled = true
            }
          },
          error: (error) => {
            console.error(error)
          }
        }
      )
      this.userData = {
        address: provider.account,
        chain: provider.chain.id,
        network: 'evm'
      }
      await ethereum.request({
        method: 'wallet_addEthereumChain',
        params: [
          {
            chainId: '0xaa36a7',
            chainName: 'Sepolia Test Network',
            nativeCurrency: {
              name: 'SepoliaETH',
              symbol: 'ETH',
              decimals: 18
            },
            rpcUrls: ['https://ethereum-sepolia.blockpi.network/v1/rpc/public'],
            blockExplorerUrls: ['https://sepolia.etherscan.io/']
          }
        ]
      })
      const targetChainId = String(SepoliaChainId)
      const currentChainId = String(provider.chain?.id)

      if (provider && currentChainId !== targetChainId) {
        this.session = false
        this.snackBarHelperService.open('PLEASE_CONNECT_TO_SEPOLIA_NETWORK', 'errorBar')
      } else {
        this.session = true
        this.getUserEthBalance()
      }
      this.changeDetectorRef.detectChanges()
    } catch (err) {
      console.log(err)
    }
  }
}
