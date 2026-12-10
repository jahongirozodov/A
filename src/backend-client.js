/* Same-origin bridge to the local ARKON service. The standalone file stays offline. */
(function (host) {
  'use strict';
  var csrf = '', boot = null;

  class BackendError extends Error {
    constructor(message, status, code, details) {
      super(message);
      this.name = 'BackendError';
      this.status = status || 0;
      this.code = code || 'request_failed';
      this.details = details || null;
    }
  }

  function messageFrom(data, fallback) {
    if (!data) return fallback;
    if (typeof data.detail === 'string') return data.detail;
    if (Array.isArray(data.detail)) return data.detail.map(function (item) {
      return (Array.isArray(item.loc) ? item.loc.slice(1).join('.') + ': ' : '') + (item.msg || 'Yaroqsiz qiymat');
    }).join('; ');
    return typeof data.message === 'string' ? data.message : fallback;
  }

  async function request(path, options) {
    options = options || {};
    if (typeof path !== 'string' || path.indexOf('/api/') !== 0 || path.indexOf('//') === 0) {
      throw new BackendError('Faqat mahalliy API manzili ruxsat etilgan.', 0, 'invalid_path');
    }
    var method = String(options.method || 'GET').toUpperCase();
    var controller = new AbortController();
    var timer = host.setTimeout(function () { controller.abort(); }, options.timeout || 20000);
    var headers = {Accept: options.download ? '*/*' : 'application/json'};
    try { if (host.ARKONI18N) headers['Accept-Language'] = host.ARKONI18N.lang(); } catch (_) { /* the service then uses the language of the settings */ }
    if (method !== 'GET' && method !== 'HEAD') headers['X-CSRF-Token'] = csrf;
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    try {
      var response = await host.fetch(path, {
        method: method, headers: headers, credentials: 'same-origin', cache: 'no-store',
        signal: controller.signal,
        body: options.body === undefined ? undefined : JSON.stringify(options.body)
      });
      if (!response.ok) {
        var detail;
        try { detail = await response.json(); } catch (_) { detail = null; }
        var error = new BackendError(messageFrom(detail, response.status === 401 ? 'Sessiya tugagan. Qayta kiring.' : 'So‘rov bajarilmadi (' + response.status + ').'), response.status, detail && detail.code, detail);
        if (response.status === 401 && options.notifyUnauthorized !== false) {
          host.dispatchEvent(new CustomEvent('arkon:sessionexpired', {detail: error}));
        }
        throw error;
      }
      if (options.download) return {blob: await response.blob(), disposition: response.headers.get('content-disposition') || '', contentType: response.headers.get('content-type') || ''};
      if (response.status === 204) return null;
      var result = await response.json();
      if (result && result.mode === 'local' && typeof result.csrf === 'string') {
        csrf = result.csrf;
        boot = result;
      }
      return result;
    } catch (error) {
      if (error instanceof BackendError) throw error;
      throw new BackendError(error.name === 'AbortError' ? 'Mahalliy xizmat belgilangan vaqtda javob bermadi.' : 'Mahalliy xizmat bilan aloqa yo‘q. ARKON xizmatini tekshiring.', 0, error.name === 'AbortError' ? 'timeout' : 'offline');
    } finally {
      host.clearTimeout(timer);
    }
  }

  async function bootstrap() {
    var result = await request('/api/bootstrap', {timeout: 10000, notifyUnauthorized: false});
    if (!result || result.mode !== 'local') throw new BackendError('ARKON mahalliy xizmati topilmadi.', 0, 'wrong_service');
    boot = result;
    csrf = typeof result.csrf === 'string' ? result.csrf : '';
    return result;
  }

  function filename(disposition, fallback) {
    var extended = /filename\*=UTF-8''([^;]+)/i.exec(disposition);
    var regular = /filename="([^"]+)"|filename=([^;]+)/i.exec(disposition);
    var name = fallback;
    if (extended) { try { name = decodeURIComponent(extended[1]); } catch (_) { /* Use the safe fallback. */ } }
    else if (regular) name = regular[1] || regular[2];
    return String(name || 'ARKON-export').replace(/[\\/\x00-\x1f<>:"|?*]/g, '_').slice(0, 180);
  }

  async function download(path, fallback, body) {
    var response = await request(path, {method: body === undefined ? 'GET' : 'POST', body: body, download: true, timeout: 120000});
    var url = URL.createObjectURL(response.blob);
    var link = document.createElement('a');
    link.href = url;
    link.download = filename(response.disposition, fallback);
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    link.remove();
    host.setTimeout(function () { URL.revokeObjectURL(url); }, 30000);
    return {filename: link.download, bytes: response.blob.size};
  }

  /** A limit as the operator reads it: whole megabytes from 1 MB up, kilobytes below (256 KiB must not read as «0 MB»). */
  function sizeLabel(bytes) {
    return bytes >= 1048576 ? Math.round(bytes / 1048576 * 10) / 10 + ' MB' : Math.max(1, Math.round(bytes / 1024)) + ' KB';
  }

  function readFile(file, maximumBytes) {
    maximumBytes = maximumBytes || 32 * 1024 * 1024;
    if (!file) return Promise.reject(new BackendError('Fayl tanlanmagan.', 0, 'missing_file'));
    if (!file.size || file.size > maximumBytes) return Promise.reject(new BackendError('Fayl bo‘sh yoki ruxsat etilgan hajmdan katta (ko‘pi bilan ' + sizeLabel(maximumBytes) + ').', 0, 'file_size'));
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onerror = function () { reject(new BackendError('Faylni o‘qib bo‘lmadi.', 0, 'file_read')); };
      reader.onload = function () {
        var content = String(reader.result || '').split(',')[1];
        if (!content) reject(new BackendError('Faylni o‘qib bo‘lmadi.', 0, 'file_read'));
        else resolve({filename: file.name, contentBase64: content});
      };
      reader.readAsDataURL(file);
    });
  }

  host.ARKONBackend = Object.freeze({
    bootstrap: bootstrap,
    get: function (path) { return request(path); },
    post: function (path, body, options) { return request(path, Object.assign({}, options || {}, {method: 'POST', body: body === undefined ? {} : body})); },
    put: function (path, body) { return request(path, {method: 'PUT', body: body}); },
    patch: function (path, body) { return request(path, {method: 'PATCH', body: body}); },
    remove: function (path) { return request(path, {method: 'DELETE'}); },
    download: download,
    readFile: readFile,
    getBootstrap: function () { return boot ? Object.assign({}, boot, {csrf: undefined}) : null; },
    BackendError: BackendError
  });
})(window);
