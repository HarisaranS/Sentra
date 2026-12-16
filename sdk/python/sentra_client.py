"""Sentra's project inventory API using an mTLS client certificate."""
import base64
import json
import re
import ssl
import urllib.parse
import urllib.request

_LIMIT = 16 << 20
_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_SCAN = re.compile(r"[a-f0-9]{64}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, origin, token, *, ca_file, cert_file, key_file):
        address = urllib.parse.urlsplit(origin)
        if (address.scheme != "https" or not address.hostname or address.username is not None
                or address.path not in ("", "/") or address.query or address.fragment
                or not 32 <= len(token) <= 256 or any(ch.isspace() for ch in token)):
            raise ValueError("Sentra requires an HTTPS origin and bearer token")
        context = ssl.create_default_context(cafile=ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(cert_file, key_file)
        self._http = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect(),
            urllib.request.HTTPSHandler(context=context),
        )
        self._origin = "https://" + address.netloc
        self._token = token

    def _request(self, path, method="GET", body=None, proof=None):
        headers = {"Authorization": "Bearer " + self._token, "Accept": "application/json"}
        if body is not None:
            if len(body) > _LIMIT:
                raise ValueError("Sentra upload exceeds size limit")
            headers["Content-Type"] = "application/json"
        if proof is not None:
            if len(proof) > 9000:
                raise ValueError("Sentra attestation exceeds size limit")
            headers["Sentra-Attestation"] = base64.b64encode(proof).decode("ascii")
        request = urllib.request.Request(self._origin + path, body, headers, method=method)
        with self._http.open(request, timeout=30) as response:
            raw = response.read(_LIMIT + 1)
        if len(raw) > _LIMIT:
            raise ValueError("Sentra response exceeds size limit")
        return json.loads(raw)

    @staticmethod
    def _base(team, project, asset=None, scan=None):
        if any(not _ID.fullmatch(part) for part in (team, project)):
            raise ValueError("Invalid Sentra team or project")
        path = f"/v1/teams/{team}/projects/{project}/assets"
        if asset is not None:
            if not _ID.fullmatch(asset):
                raise ValueError("Invalid Sentra asset")
            path += f"/{asset}/scans"
        if scan is not None:
            if not _SCAN.fullmatch(scan):
                raise ValueError("Invalid Sentra scan")
            path += f"/{scan}"
        return path

    def organization(self):
        return self._request("/v1/organization")

    def assets(self, team, project, after=""):
        return self._request(self._base(team, project) + "?" + urllib.parse.urlencode({"after": after}))

    def scans(self, team, project, asset, after=""):
        return self._request(self._base(team, project, asset) + "?" + urllib.parse.urlencode({"after": after}))

    def upload(self, team, project, asset, report, attestation=None):
        return self._request(self._base(team, project, asset), "POST", report, attestation)

    def findings(self, team, project, asset, scan, kind="", after=0):
        query = urllib.parse.urlencode({"kind": kind, "after": after})
        return self._request(self._base(team, project, asset, scan) + "/findings?" + query)
