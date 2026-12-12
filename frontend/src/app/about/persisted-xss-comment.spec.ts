/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { EventEmitter, NO_ERRORS_SCHEMA } from '@angular/core'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { provideHttpClientTesting } from '@angular/common/http/testing'
import { MatCardModule } from '@angular/material/card'
import { of } from 'rxjs'
import { TranslateModule, TranslateService } from '@ngx-translate/core'
import { DomSanitizer } from '@angular/platform-browser'
import { Gallery } from 'ng-gallery'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { ConfigurationService } from '../Services/configuration.service'
import { FeedbackService } from '../Services/feedback.service'
import { AboutComponent } from './about.component'

describe('AboutComponent stored comment', () => {
  const storedComment = '<iframe src="javascript:alert(`xss`)">'

  let fixture: ComponentFixture<AboutComponent>
  let component: AboutComponent
  let feedbackService: any
  let galleryRef: any
  let sanitizer: any

  beforeEach(async () => {
    feedbackService = { find: vi.fn().mockName('FeedbackService.find') }
    feedbackService.find.mockReturnValue(of([]))
    galleryRef = { addImage: vi.fn().mockName('GalleryRef.addImage') }
    sanitizer = {
      bypassSecurityTrustHtml: vi.fn().mockName('DomSanitizer.bypassSecurityTrustHtml').mockImplementation((value: string) => value)
    }
    const configurationService: any = {
      getApplicationConfiguration: vi.fn().mockName('ConfigurationService.getApplicationConfiguration')
    }
    configurationService.getApplicationConfiguration.mockReturnValue(of({ application: {} }))
    const translateService: any = { get: vi.fn().mockName('TranslateService.get') }
    translateService.get.mockReturnValue(of({}))
    translateService.onLangChange = new EventEmitter()
    translateService.onTranslationChange = new EventEmitter()
    translateService.onFallbackLangChange = new EventEmitter()
    translateService.onDefaultLangChange = new EventEmitter()

    await TestBed.configureTestingModule({
      schemas: [NO_ERRORS_SCHEMA],
      imports: [MatCardModule, AboutComponent, TranslateModule.forRoot()],
      providers: [
        { provide: ConfigurationService, useValue: configurationService },
        { provide: TranslateService, useValue: translateService },
        { provide: FeedbackService, useValue: feedbackService },
        { provide: Gallery, useValue: { ref: vi.fn().mockName('Gallery.ref').mockReturnValue(galleryRef) } },
        { provide: DomSanitizer, useValue: sanitizer },
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting()
      ]
    }).compileComponents()

    fixture = TestBed.createComponent(AboutComponent)
    component = fixture.componentInstance
    fixture.detectChanges()
  })

  it('does not place a stored javascript iframe into trusted carousel HTML', () => {
    feedbackService.find.mockReturnValue(of([{ comment: storedComment, rating: 1 }]))

    component.populateSlideshowFromFeedbacks()

    const trusted = sanitizer.bypassSecurityTrustHtml.mock.calls.map(call => String(call[0])).join('\n')
    const shown = galleryRef.addImage.mock.calls.map(call => String(call[0].args)).join('\n')
    expect(trusted).not.toContain('<iframe')
    expect(trusted).not.toContain('<script')
    expect(shown).not.toContain('<iframe')
    expect(shown).not.toContain('<script')
  })
})
