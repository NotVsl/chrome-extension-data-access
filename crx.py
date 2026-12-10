"""Reading Chrome extension packages (.crx, format version 3) and manifests."""
import base64, hashlib, io, json, os, re, shutil, struct, zipfile


def _varint(buf, i):
    shift = value = 0
    while True:
        b = buf[i]; i += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            return value, i
        shift += 7


def _fields(buf):
    i = 0
    while i < len(buf):
        key, i = _varint(buf, i)
        number, wire = key >> 3, key & 7
        if wire == 2:
            size, i = _varint(buf, i)
            yield number, buf[i:i + size]
            i += size
        elif wire == 0:
            _, i = _varint(buf, i)
        elif wire == 1:
            i += 8
        elif wire == 5:
            i += 4
        else:
            raise ValueError("unexpected protobuf wire type")


def id_from_public_key(der):
    digest = hashlib.sha256(der).hexdigest()[:32]
    return "".join(chr(ord("a") + int(c, 16)) for c in digest)


def read_crx(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"Cr24":
        raise ValueError("not a CRX file")
    version, header_len = struct.unpack("<II", data[4:12])
    if version != 3:
        raise ValueError(f"CRX version {version} is not supported")
    header = data[12:12 + header_len]
    zip_bytes = data[12 + header_len:]
    crx_id, keys = None, []
    for number, value in _fields(header):
        if number in (2, 3):
            for n2, v2 in _fields(value):
                if n2 == 1:
                    keys.append(v2)
        elif number == 10000:
            for n2, v2 in _fields(value):
                if n2 == 1:
                    crx_id = v2
    for key in keys:
        if crx_id is None or hashlib.sha256(key).digest()[:16] == crx_id:
            return zip_bytes, id_from_public_key(key), base64.b64encode(key).decode()
    raise ValueError("no public key matching the extension id")


def unpack_crx(path, dest):
    zip_bytes, ext_id, key = read_crx(path)
    if os.path.exists(dest):
        shutil.rmtree(dest)
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
        for info in z.infolist():
            name = info.filename
            if name.startswith("/") or ".." in name.split("/"):
                continue
            z.extract(info, dest)
    manifest_path = os.path.join(dest, "manifest.json")
    manifest = load_manifest(dest)
    if "key" not in manifest:
        manifest["key"] = key
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, ensure_ascii=False)
    return ext_id


def load_manifest(ext_dir):
    with open(os.path.join(ext_dir, "manifest.json"), "rb") as f:
        raw = f.read().decode("utf-8-sig")
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return json.loads(re.sub(r"^\s*//.*$", "", raw, flags=re.M))


def message(ext_dir, manifest, text):
    m = re.fullmatch(r"__MSG_(.+)__", str(text or ""))
    if not m:
        return text
    for locale in ("en", "en_US", "en_GB", manifest.get("default_locale", "")):
        p = os.path.join(ext_dir, "_locales", locale, "messages.json")
        if os.path.exists(p):
            try:
                with open(p, encoding="utf-8-sig") as f:
                    msgs = {k.lower(): v for k, v in json.load(f).items()}
                if m.group(1).lower() in msgs:
                    return msgs[m.group(1).lower()].get("message", text)
            except Exception:
                pass
    return text


def extension_id(ext_dir):
    key = load_manifest(ext_dir).get("key")
    return id_from_public_key(base64.b64decode(key)) if key else None


ALL_HOSTS = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "https://*/", "http://*/"}


def matches_all_sites(patterns):
    pats = set(patterns or [])
    return bool(pats & {"<all_urls>", "*://*/*", "https://*/*", "*://*/", "https://*/"})
