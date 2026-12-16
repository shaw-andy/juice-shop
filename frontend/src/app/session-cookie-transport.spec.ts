/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { Component, EventEmitter, provideZoneChangeDetection } from '@angular/core'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { provideHttpClientTesting } from '@angular/common/http/testing'
import { ReactiveFormsModule } from '@angular/forms'
import { RouterModule } from '@angular/router'
import { MatCardModule } from '@angular/material/card'
import { MatCheckboxModule } from '@angular/material/checkbox'
import { MatDialog, MatDialogModule } from '@angular/material/dialog'
import { MatDividerModule } from '@angular/material/divider'
import { MatExpansionModule } from '@angular/material/expansion'
import { MatFormFieldModule } from '@angular/material/form-field'
import { MatIconModule } from '@angular/material/icon'
import { MatInputModule } from '@angular/material/input'
import { MatRadioModule } from '@angular/material/radio'
import { MatSnackBar } from '@angular/material/snack-bar'
import { MatTableModule } from '@angular/material/table'
import { MatTooltipModule } from '@angular/material/tooltip'
import { TranslateModule, TranslateService } from '@ngx-translate/core'
import { JSDOM } from 'jsdom'
import { CookieModule } from 'ngy-cookie'
import { of } from 'rxjs'
import { BasketService } from './Services/basket.service'
import { ConfigurationService } from './Services/configuration.service'
import { DeliveryService } from './Services/delivery.service'
import { SnackBarHelperService } from './Services/snack-bar-helper.service'
import { TwoFactorAuthService } from './Services/two-factor-auth-service'
import { UserService } from './Services/user.service'
import { WalletService } from './Services/wallet.service'
import { WindowRefService } from './Services/window-ref.service'
import { LoginComponent } from './login/login.component'
import { OAuthComponent } from './oauth/oauth.component'
import { PaymentComponent } from './payment/payment.component'
import { PaymentMethodComponent } from './payment-method/payment-method.component'
import { TwoFactorAuthEnterComponent } from './two-factor-auth-enter/two-factor-auth-enter.component'

const SESSION_COOKIE = 'token'
const SESSION_PLACEHOLDER = 'shopper-session-placeholder'
const PLAIN_HTTP_SHOP = 'http://juice-shop.example/profile'

@Component({ template: '' })
class BlankRouteComponent {}

/**
 * Replay a cookie write the way the browser stores it, then read the cookies
 * that would be attached to a later plain HTTP request to the shop.
 * jsdom's document.cookie uses the same cookie jar it attaches to requests.
 */
function cookiesSentOnPlainHttp (setCookieLine: string): string {
  const dom = new JSDOM('<!doctype html><html><body></body></html>', { url: PLAIN_HTTP_SHOP })
  dom.window.document.cookie = setCookieLine
  const header = dom.window.document.cookie
  dom.window.close()
  return header
}

function sessionCookieWrites (writes: string[]): string[] {
  return writes.filter((line) => line.startsWith(`${SESSION_COOKIE}=`))
}

function beginCookieCapture (): string[] {
  const writes: string[] = []
  const desc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie')
  if (desc?.get == null || desc.set == null) {
    throw new Error('document.cookie cannot be observed')
  }
  Object.defineProperty(document, 'cookie', {
    configurable: true,
    enumerable: desc.enumerable ?? true,
    get () {
      return desc.get!.call(document)
    },
    set (value: string) {
      writes.push(String(value))
      desc.set!.call(document, value)
    }
  })
  return writes
}

function endCookieCapture (): void {
  delete (document as Document & { cookie?: string }).cookie
}

function expectSessionCookieWithheldFromPlainHttp (writes: string[]): void {
  const sessionWrites = sessionCookieWrites(writes)
  const sent = sessionWrites.flatMap((line) => cookiesSentOnPlainHttp(line).split(';').map((part) => part.trim()))
  expect(sent.some((part) => part.startsWith(`${SESSION_COOKIE}=`))).toBe(false)
}

describe('session cookie transport', () => {
  afterEach(() => {
    endCookieCapture()
    localStorage.clear()
    sessionStorage.clear()
  })

  it('withholds the login session cookie from plain HTTP requests', () => {
    const writes = beginCookieCapture()
    const userService = {
      login: vi.fn().mockReturnValue(of({ token: SESSION_PLACEHOLDER, bid: 1 })),
      isLoggedIn: { next: vi.fn() }
    }
    const basketService = {
      mergeGuestBasketIntoUserBasket: vi.fn().mockReturnValue(of(undefined)),
      updateNumberOfCartItems: vi.fn()
    }
    const configurationService = {
      getApplicationConfiguration: vi.fn().mockReturnValue(of({}))
    }
    const windowRefService = {
      nativeWindow: { location: { protocol: 'http:', host: 'juice-shop.example', replace: vi.fn() } }
    }

    TestBed.configureTestingModule({
      imports: [
        RouterModule.forRoot([{ path: '**', component: BlankRouteComponent }]),
        ReactiveFormsModule,
        CookieModule.forRoot(),
        TranslateModule.forRoot(),
        MatCardModule,
        MatCheckboxModule,
        MatFormFieldModule,
        MatIconModule,
        MatInputModule,
        MatTooltipModule,
        LoginComponent
      ],
      providers: [
        { provide: UserService, useValue: userService },
        { provide: BasketService, useValue: basketService },
        { provide: ConfigurationService, useValue: configurationService },
        { provide: WindowRefService, useValue: windowRefService },
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting(),
        provideZoneChangeDetection()
      ]
    })
    const fixture: ComponentFixture<LoginComponent> = TestBed.createComponent(LoginComponent)
    fixture.componentInstance.emailControl.setValue('shopper@example.test')
    fixture.componentInstance.passwordControl.setValue('placeholder')
    fixture.componentInstance.login()

    expectSessionCookieWithheldFromPlainHttp(writes)
  })

  it('withholds the two-factor session cookie from plain HTTP requests', () => {
    const writes = beginCookieCapture()
    const userService = { isLoggedIn: { next: vi.fn() } }
    const twoFactorAuthService = {
      verify: vi.fn().mockReturnValue(of({ token: SESSION_PLACEHOLDER, bid: 1 }))
    }

    TestBed.configureTestingModule({
      imports: [
        RouterModule.forRoot([{ path: '**', component: BlankRouteComponent }]),
        ReactiveFormsModule,
        CookieModule.forRoot(),
        TranslateModule.forRoot(),
        MatCardModule,
        MatFormFieldModule,
        MatIconModule,
        MatInputModule,
        MatTooltipModule,
        TwoFactorAuthEnterComponent
      ],
      providers: [
        { provide: UserService, useValue: userService },
        { provide: TwoFactorAuthService, useValue: twoFactorAuthService },
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting(),
        provideZoneChangeDetection()
      ]
    })
    const fixture: ComponentFixture<TwoFactorAuthEnterComponent> = TestBed.createComponent(TwoFactorAuthEnterComponent)
    fixture.componentInstance.twoFactorForm.setValue({ token: '000000' })
    fixture.componentInstance.verify()

    expectSessionCookieWithheldFromPlainHttp(writes)
  })

  it('withholds the Google sign-in session cookie from plain HTTP requests', () => {
    const writes = beginCookieCapture()
    const userService = {
      oauthLogin: vi.fn(),
      save: vi.fn(),
      login: vi.fn().mockReturnValue(of({ token: SESSION_PLACEHOLDER, bid: 1 })),
      isLoggedIn: { next: vi.fn() }
    }

    TestBed.configureTestingModule({
      imports: [
        RouterModule.forRoot([{ path: '**', component: BlankRouteComponent }]),
        ReactiveFormsModule,
        CookieModule.forRoot(),
        TranslateModule.forRoot(),
        MatCardModule,
        OAuthComponent
      ],
      providers: [
        { provide: UserService, useValue: userService },
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting(),
        provideZoneChangeDetection()
      ]
    })
    const fixture: ComponentFixture<OAuthComponent> = TestBed.createComponent(OAuthComponent)
    fixture.componentInstance.login({ email: 'shopper@example.test' })

    expectSessionCookieWithheldFromPlainHttp(writes)
  })

  it('withholds the deluxe upgrade session cookie from plain HTTP requests', () => {
    const writes = beginCookieCapture()
    const userService = {
      deluxeStatus: vi.fn().mockReturnValue(of({})),
      upgradeToDeluxe: vi.fn().mockReturnValue(of({ token: SESSION_PLACEHOLDER })),
      saveLastLoginIp: vi.fn().mockReturnValue(of({})),
      isLoggedIn: { next: vi.fn() }
    }
    const translateService = {
      get: vi.fn().mockReturnValue(of('')),
      onLangChange: new EventEmitter(),
      onTranslationChange: new EventEmitter(),
      onFallbackLangChange: new EventEmitter(),
      onDefaultLangChange: new EventEmitter()
    }

    TestBed.configureTestingModule({
      imports: [
        RouterModule.forRoot([{ path: '**', component: BlankRouteComponent }]),
        ReactiveFormsModule,
        CookieModule.forRoot(),
        TranslateModule.forRoot(),
        MatCardModule,
        MatDialogModule,
        MatDividerModule,
        MatExpansionModule,
        MatFormFieldModule,
        MatIconModule,
        MatInputModule,
        MatRadioModule,
        MatTableModule,
        MatTooltipModule,
        PaymentComponent,
        PaymentMethodComponent
      ],
      providers: [
        { provide: UserService, useValue: userService },
        { provide: TranslateService, useValue: translateService },
        { provide: BasketService, useValue: { applyCoupon: vi.fn().mockReturnValue(of({})) } },
        { provide: ConfigurationService, useValue: { getApplicationConfiguration: vi.fn().mockReturnValue(of({})) } },
        { provide: DeliveryService, useValue: { getById: vi.fn().mockReturnValue(of({ price: 0 })) } },
        { provide: WalletService, useValue: { get: vi.fn().mockReturnValue(of(0)), put: vi.fn().mockReturnValue(of({})) } },
        { provide: MatDialog, useValue: { open: vi.fn() } },
        { provide: MatSnackBar, useValue: { open: vi.fn() } },
        { provide: SnackBarHelperService, useValue: { open: vi.fn() } },
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting(),
        provideZoneChangeDetection()
      ]
    })
    const fixture: ComponentFixture<PaymentComponent> = TestBed.createComponent(PaymentComponent)
    fixture.componentInstance.mode = 'deluxe'
    fixture.componentInstance.choosePayment()

    expectSessionCookieWithheldFromPlainHttp(writes)
  })
})
