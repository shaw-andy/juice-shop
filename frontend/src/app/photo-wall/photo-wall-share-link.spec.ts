/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { MatSnackBar } from '@angular/material/snack-bar'
import { TranslateModule } from '@ngx-translate/core'
import { PhotoWallComponent } from './photo-wall.component'
import { PhotoWallService } from '../Services/photo-wall.service'
import { ConfigurationService } from '../Services/configuration.service'

const ATTACKER_LINK = 'https://attacker.example/phish'
const REPLACEMENT_MESSAGE = 'Account check required'
const CAPTION_PREFIX = 'Fresh juice'
// Caption a registered user can store. Ampersands start extra query parameters,
// and the hash would cut the rest of the share address off if it is left raw.
const CAPTION = `${CAPTION_PREFIX}&url=${ATTACKER_LINK}&text=${encodeURIComponent(REPLACEMENT_MESSAGE)}#owned-fragment`

describe('PhotoWallComponent share links', () => {
  let fixture: ComponentFixture<PhotoWallComponent>
  let httpMock: HttpTestingController

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [TranslateModule.forRoot(), PhotoWallComponent],
      providers: [
        PhotoWallService,
        ConfigurationService,
        { provide: MatSnackBar, useValue: { open: () => {} } },
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting()
      ]
    })
    fixture = TestBed.createComponent(PhotoWallComponent)
    httpMock = TestBed.inject(HttpTestingController)
  })

  afterEach(() => {
    httpMock.verify()
  })

  it('keeps a caption inside the share text so it cannot add a link or replace the message', () => {
    fixture.detectChanges()

    httpMock.expectOne('http://localhost:3000/rest/memories/').flush({
      status: 'success',
      data: [{
        imagePath: 'assets/public/images/uploads/juice.jpg',
        caption: CAPTION,
        User: { username: 'alice' }
      }]
    })
    httpMock.expectOne('http://localhost:3000/rest/admin/application-configuration').flush({
      config: {
        application: {
          social: {
            twitterUrl: 'https://twitter.com/owasp_juiceshop',
            blueSkyUrl: 'https://bsky.app/profile/owasp-juice.shop',
            mastodonUrl: 'https://fosstodon.org/@owasp_juiceshop'
          }
        }
      }
    })
    fixture.detectChanges()

    const anchors = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll<HTMLAnchorElement>('.overlay a')
    )
    expect(anchors.length).toBe(3)

    for (const anchor of anchors) {
      const shareUrl = new URL(anchor.href)
      const texts = shareUrl.searchParams.getAll('text')
      const attachedLinks = shareUrl.searchParams.getAll('url')

      expect(attachedLinks.some(value => value.includes('attacker.example'))).toBe(false)
      expect(texts.filter(value => value.includes(REPLACEMENT_MESSAGE) && !value.includes(CAPTION_PREFIX))).toEqual([])
      expect(shareUrl.hash.includes('owned-fragment')).toBe(false)
      expect(texts.length).toBeLessThanOrEqual(1)
    }
  })
})
