export interface Cookie {
  name: string;
  value: string;
  domain: string;
  hostOnly: boolean;
  path: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite?: string;
  maxAge?: number;
  expires?: number;
}

function matchesDomain(host: string, domain: string) {
  return host === domain || (!/^[\d.]+$/.test(host) && host.endsWith("." + domain));
}

// RFC 6265 storage and request selection for the suite's same-site HTTP clients.
// Keep wire values encoded. Expires can contain a comma and values can contain '='.
export class CookieJar {
  private stored = new Map<string, Cookie>();

  receive(url: URL, headers: Headers, now = Date.now()) {
    const received: Cookie[] = [];
    for (const line of headers.getSetCookie()) {
      const [pair, ...attributes] = line.split(";");
      const equals = pair.indexOf("=");
      if (equals <= 0) continue;
      const cookie: Cookie = {
        name: pair.slice(0, equals).trim(), value: pair.slice(equals + 1).trim(),
        domain: url.hostname, hostOnly: true,
        path: url.pathname.slice(0, url.pathname.lastIndexOf("/")) || "/",
        httpOnly: false, secure: false,
      };
      for (const attribute of attributes) {
        const [name, ...rest] = attribute.split("=");
        const value = rest.join("=").trim();
        switch (name.trim().toLowerCase()) {
          case "domain":
            if (value) {
              cookie.domain = value.toLowerCase().replace(/^\./, "");
              cookie.hostOnly = false;
            }
            break;
          case "path": if (value.startsWith("/")) cookie.path = value; break;
          case "httponly": cookie.httpOnly = true; break;
          case "secure": cookie.secure = true; break;
          case "samesite": cookie.sameSite = value.toLowerCase(); break;
          case "max-age": if (/^-?\d+$/.test(value)) cookie.maxAge = Number(value); break;
          case "expires": if (Number.isFinite(Date.parse(value))) cookie.expires = Date.parse(value); break;
        }
      }
      if (!matchesDomain(url.hostname, cookie.domain) || (cookie.secure && url.protocol !== "https:")) continue;
      if (cookie.maxAge !== undefined) cookie.expires = now + cookie.maxAge * 1000;
      const key = JSON.stringify([cookie.name, cookie.domain, cookie.path]);
      if (cookie.expires !== undefined && cookie.expires <= now) this.stored.delete(key);
      else this.stored.set(key, cookie);
      received.push(cookie);
    }
    return received;
  }

  forUrl(url: URL, now = Date.now()) {
    const result: Cookie[] = [];
    for (const [key, cookie] of this.stored) {
      if (cookie.expires !== undefined && cookie.expires <= now) {
        this.stored.delete(key);
        continue;
      }
      if (cookie.secure && url.protocol !== "https:") continue;
      if (cookie.hostOnly ? url.hostname !== cookie.domain : !matchesDomain(url.hostname, cookie.domain)) continue;
      const prefix = cookie.path.endsWith("/") ? cookie.path : cookie.path + "/";
      if (url.pathname === cookie.path || url.pathname.startsWith(prefix)) result.push(cookie);
    }
    return result.sort((a, b) => b.path.length - a.path.length);
  }

  header(url: URL, now = Date.now()) {
    return this.forUrl(url, now).map(c => c.name + "=" + c.value).join("; ");
  }
}
