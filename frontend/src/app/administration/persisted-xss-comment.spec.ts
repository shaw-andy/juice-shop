/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { provideHttpClientTesting } from '@angular/common/http/testing'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { MatTableModule } from '@angular/material/table'
import { MatDialog, MatDialogModule } from '@angular/material/dialog'
import { MatPaginatorModule } from '@angular/material/paginator'
import { MatCardModule } from '@angular/material/card'
import { MatDividerModule } from '@angular/material/divider'
import { MatIconModule } from '@angular/material/icon'
import { TranslateModule } from '@ngx-translate/core'
import { DomSanitizer } from '@angular/platform-browser'
import { of } from 'rxjs'
import { CookieService } from 'ngy-cookie'
import { FeedbackDetailsComponent } from '../feedback-details/feedback-details.component'
import { FeedbackService } from '../Services/feedback.service'
import { UserService } from '../Services/user.service'
import { AdministrationComponent } from './administration.component'

describe('AdministrationComponent stored comment', () => {
  const storedComment = '<iframe src="javascript:alert(`xss`)">'

  let fixture: ComponentFixture<AdministrationComponent>
  let component: AdministrationComponent
  let feedbackService: any
  let dialog: any

  beforeEach(async () => {
    dialog = { open: vi.fn().mockName('MatDialog.open') }
    feedbackService = {
      find: vi.fn().mockName('FeedbackService.find'),
      del: vi.fn().mockName('FeedbackService.del')
    }
    feedbackService.find.mockReturnValue(of([{ comment: 'plain', rating: 1, UserId: 1 }]))
    feedbackService.del.mockReturnValue(of(null))
    const userService: any = { find: vi.fn().mockName('UserService.find') }
    userService.find.mockReturnValue(of([{ email: 'customer@example.com' }]))
    const cookieService: any = {
      get: vi.fn().mockName('CookieService.get'),
      put: vi.fn().mockName('CookieService.put')
    }
    cookieService.get.mockReturnValue('false')

    await TestBed.configureTestingModule({
      imports: [
        MatTableModule,
        TranslateModule.forRoot(),
        MatDialogModule,
        MatPaginatorModule,
        MatDividerModule,
        MatCardModule,
        MatIconModule,
        AdministrationComponent
      ],
      providers: [
        { provide: MatDialog, useValue: dialog },
        { provide: UserService, useValue: userService },
        { provide: FeedbackService, useValue: feedbackService },
        { provide: CookieService, useValue: cookieService },
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting()
      ]
    }).compileComponents()

    fixture = TestBed.createComponent(AdministrationComponent)
    component = fixture.componentInstance
    fixture.detectChanges()
  })

  it('does not mark a stored javascript iframe comment as trusted HTML', () => {
    feedbackService.find.mockReturnValue(of([{ comment: storedComment, rating: 1, UserId: 1 }]))
    const sanitizer = TestBed.inject(DomSanitizer)
    const trusted = vi.spyOn(sanitizer, 'bypassSecurityTrustHtml')

    component.findAllFeedbacks()

    const commentHtml = trusted.mock.calls.map(call => String(call[0])).join('\n')
    expect(commentHtml).not.toContain('<iframe')
    expect(commentHtml).not.toContain('<script')

    const shown = component.feedbackDataSource.data[0].comment
    component.showFeedbackDetails(shown, 1)
    expect(dialog.open).toHaveBeenCalledWith(FeedbackDetailsComponent, {
      data: { feedback: shown, id: 1 }
    })
    expect(String(shown)).not.toContain('<iframe')
    expect(String(shown)).not.toContain('<script')
  })
})