/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type HttpEvent, type HttpHandler, type HttpInterceptor, type HttpRequest } from '@angular/common/http'
import { Injectable } from '@angular/core'
import { type Observable } from 'rxjs'
import { environment } from '../../environments/environment'

// Session credentials must never leave the shop: compare the resolved origin, not the URL string.
function isShopOrigin (url: string): boolean {
  try {
    const base = document.baseURI
    const origin = new URL(url, base).origin
    return origin !== 'null' && (origin === window.location.origin || origin === new URL(environment.hostServer, base).origin)
  } catch {
    return false
  }
}

@Injectable()
export class RequestInterceptor implements HttpInterceptor {
  intercept (req: HttpRequest<any>, next: HttpHandler): Observable<HttpEvent<any>> {
    if (!isShopOrigin(req.url)) {
      return next.handle(req)
    }
    if (localStorage.getItem('token')) {
      req = req.clone({
        setHeaders: {
          Authorization: `Bearer ${localStorage.getItem('token')}`
        }
      })
    }
    if (localStorage.getItem('email')) {
      req = req.clone({
        setHeaders: {
          'X-User-Email': String(localStorage.getItem('email'))
        }
      })
    }
    return next.handle(req)
  }
}
