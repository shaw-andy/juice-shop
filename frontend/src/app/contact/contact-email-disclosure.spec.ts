/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { TranslateModule, TranslateService } from '@ngx-translate/core'
import { CaptchaService } from '../Services/captcha.service'
import { provideHttpClientTesting } from '@angular/common/http/testing'
import { UserService } from '../Services/user.service'
import { MatCardModule } from '@angular/material/card'
import { MatFormFieldModule } from '@angular/material/form-field'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { MatSnackBar, MatSnackBarModule } from '@angular/material/snack-bar'
import { EventEmitter } from '@angular/core'
import { ContactComponent } from './contact.component'
import { MatInputModule } from '@angular/material/input'
import { ReactiveFormsModule } from '@angular/forms'
import { FeedbackService } from '../Services/feedback.service'
import { MatSliderModule } from '@angular/material/slider'
import { of } from 'rxjs'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'

describe('ContactComponent login-address disclosure', () => {
  let component: ContactComponent
  let fixture: ComponentFixture<ContactComponent>
  let userService: any
  let feedbackService: any
  let captchaService: any
  let snackBar: any
  let translateService: any

  beforeEach(async () => {
    translateService = {
      get: vi.fn().mockName('TranslateService.get')
    }
    translateService.get.mockReturnValue(of({}))
    translateService.onLangChange = new EventEmitter()
    translateService.onTranslationChange = new EventEmitter()
    translateService.onFallbackLangChange = new EventEmitter()
    translateService.onDefaultLangChange = new EventEmitter()
    userService = {
      whoAmI: vi.fn().mockName('UserService.whoAmI')
    }
    userService.whoAmI.mockReturnValue(of({}))
    snackBar = {
      open: vi.fn().mockName('MatSnackBar.open')
    }
    feedbackService = {
      save: vi.fn().mockName('FeedbackService.save')
    }
    feedbackService.save.mockReturnValue(of({}))
    captchaService = {
      getCaptcha: vi.fn().mockName('CaptchaService.getCaptcha')
    }
    captchaService.getCaptcha.mockReturnValue(of({}))

    await TestBed.configureTestingModule({
      imports: [TranslateModule.forRoot(),
        ReactiveFormsModule,
        MatSliderModule,
        MatCardModule,
        MatFormFieldModule,
        MatInputModule,
        MatSnackBarModule,
        ContactComponent],
      providers: [
        { provide: UserService, useValue: userService },
        { provide: MatSnackBar, useValue: snackBar },
        { provide: FeedbackService, useValue: feedbackService },
        { provide: CaptchaService, useValue: captchaService },
        { provide: TranslateService, useValue: translateService },
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting()
      ]
    })
      .compileComponents()
  })

  beforeEach(() => {
    fixture = TestBed.createComponent(ContactComponent)
    component = fixture.componentInstance
    fixture.detectChanges()
  })

  const loginAddress = 'person@example.com'
  const addressTail = loginAddress.slice(3)

  function signIn (): void {
    userService.whoAmI.mockReturnValue(of({ id: 7, email: loginAddress }))
    component.ngOnInit()
  }

  it('does not place the login address tail in the author field', () => {
    signIn()
    expect(String(component.authorControl.value).includes(addressTail)).toBe(false)
  })

  it('does not send the login address tail in the public feedback comment', () => {
    signIn()
    component.captchaId = 1
    component.captchaControl.setValue('1')
    component.feedbackControl.setValue('Thanks for the juice')
    component.rating = 3
    component.save()

    const saved = feedbackService.save.mock.calls.at(-1)[0]
    expect(String(saved.comment).includes(addressTail)).toBe(false)
    expect(String(saved.comment).includes(loginAddress)).toBe(false)
  })
})
