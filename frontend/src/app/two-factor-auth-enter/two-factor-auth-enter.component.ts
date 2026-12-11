/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { Component, NgZone, inject, ChangeDetectionStrategy } from '@angular/core'
import { UntypedFormControl, UntypedFormGroup, Validators, FormsModule, ReactiveFormsModule } from '@angular/forms'
import { TwoFactorAuthService } from '../Services/two-factor-auth-service'
import { CookieService } from 'ngy-cookie'
import { UserService } from '../Services/user.service'
import { BasketService } from '../Services/basket.service'
import { Router } from '@angular/router'
import { of } from 'rxjs'
import { catchError } from 'rxjs/operators'
import { library } from '@fortawesome/fontawesome-svg-core'
import { faUnlockAlt } from '@fortawesome/free-solid-svg-icons'
import { MatButtonModule } from '@angular/material/button'
import { MatTooltip } from '@angular/material/tooltip'
import { MatIconModule } from '@angular/material/icon'
import { MatInputModule } from '@angular/material/input'
import { MatFormFieldModule, MatLabel, MatSuffix, MatHint, MatError } from '@angular/material/form-field'

import { TranslateModule } from '@ngx-translate/core'
import { MatCardModule } from '@angular/material/card'

library.add(faUnlockAlt)

interface TokenEnterFormFields {
  token: string
}

@Component({
  changeDetection: ChangeDetectionStrategy.Eager,
  selector: 'app-two-factor-auth-enter',
  templateUrl: './two-factor-auth-enter.component.html',
  styleUrls: ['./two-factor-auth-enter.component.scss'],
  imports: [MatCardModule, TranslateModule, FormsModule, ReactiveFormsModule, MatFormFieldModule, MatLabel, MatInputModule, MatIconModule, MatSuffix, MatTooltip, MatHint, MatError, MatButtonModule, MatIconModule]
})
export class TwoFactorAuthEnterComponent {
  private readonly twoFactorAuthService = inject(TwoFactorAuthService)
  private readonly cookieService = inject(CookieService)
  private readonly userService = inject(UserService)
  private readonly basketService = inject(BasketService)
  private readonly router = inject(Router)
  private readonly ngZone = inject(NgZone)

  public twoFactorForm: UntypedFormGroup = new UntypedFormGroup({
    token: new UntypedFormControl('', [Validators.minLength(6), Validators.maxLength(6), Validators.required, Validators.pattern('^[\\d]{6}$')])
  })

  public errored = false

  verify () {
    const fields: TokenEnterFormFields = this.twoFactorForm.value

    this.twoFactorAuthService.verify(fields.token).subscribe({
      next: (authentication) => {
        localStorage.setItem('token', authentication.token)
        const expires = new Date()
        expires.setHours(expires.getHours() + 8)
        this.cookieService.put('token', authentication.token, { expires })
        sessionStorage.setItem('bid', authentication.bid?.toString())
        this.mergeGuestBasket(authentication.bid)
      },
      error: (error) => {
        this.errored = true
        setTimeout(() => {
          this.errored = false
        }, 5 * 1000)
        return error
      }
    })
  }

  private mergeGuestBasket (basketId?: number) {
    const finishLogin = () => {
      this.basketService.updateNumberOfCartItems()
      this.userService.isLoggedIn.next(true)
      this.ngZone.run(async () => await this.router.navigate(['/search']))
    }

    if (basketId == null) {
      finishLogin()
      return
    }

    this.basketService.mergeGuestBasketIntoUserBasket(basketId)
      .pipe(
        catchError((err) => {
          console.log(err)
          return of(void 0)
        })
      )
      .subscribe(() => {
        finishLogin()
      })
  }
}
