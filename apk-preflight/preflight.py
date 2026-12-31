#!/usr/bin/env python3
"""APK preflight gate: catch install/launch-breaking defects before an APK is sent.

Pure stdlib (python3, no SDK, no adb, no emulator). Order follows what actually
breaks on a real phone:

  1. zip/APK sanity + APK signature block
  2. manifest: package, versionCode/Name, minSdk/targetSdk, launcher activity,
     TTS engine declaration, extractNativeLibs, debuggable
  3. ABI coverage vs the target device ABI
  4. ELF DT_NEEDED resolution for every bundled .so  <-- catches
     "dlopen failed: library libc++_shared.so not found"
  5. RPATH/RUNPATH escaping the APK
  6. 16 KB page alignment (Android 15+)
  7. native lib compression vs extractNativeLibs=false
  8. UI language: locales in resources.arsc + Arabic strings in DEX

Exit: 0 = PASS, 1 = FAIL, 2 = usage error.
This is static. It cannot replace launching the app; it only removes the
defects that are provable from the bytes.
"""
import argparse, json, os, re, struct, sys, zipfile

# ---------------------------------------------------------------- ELF helpers
PT_LOAD, PT_DYNAMIC = 1, 2
DT_NEEDED, DT_STRTAB, DT_SONAME, DT_RPATH, DT_RUNPATH = 1, 5, 14, 15, 29

# Android public platform libs (NDK "system" libs) that are always on device.
SYSTEM_LIBS = {
    "libc.so", "libm.so", "libdl.so", "liblog.so", "libandroid.so", "libz.so",
    "libjnigraphics.so", "libstdc++.so", "libEGL.so", "libGLESv1_CM.so",
    "libGLESv2.so", "libGLESv3.so", "libOpenSLES.so", "libOpenMAXAL.so",
    "libmediandk.so", "libvulkan.so", "libaaudio.so", "libcamera2ndk.so",
    "libnativewindow.so", "libsync.so", "libneuralnetworks.so",
    "libbinder_ndk.so", "libicu.so", "libnativehelper.so", "libamidi.so",
    "libwebviewchromium_plat_support.so", "libft2.so", "libhwui.so",
}
# Ships in /system on some builds but is NOT a supported NDK system lib: an app
# that links it must bundle it, or dlopen fails on devices that lack it.
MUST_BUNDLE = {"libc++_shared.so", "libc++_static.so", "libgnustl_shared.so",
               "libgcc_shared.so", "libgomp.so"}


def elf_symbols(data):
    """Return (defined, undefined) dynamic symbol name sets via section headers."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return set(), set()
    bits = 64 if data[4] == 2 else 32
    endian = "<" if data[5] == 1 else ">"
    if bits == 64:
        e_shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
        e_shentsize = struct.unpack_from(endian + "H", data, 0x3A)[0]
        e_shnum = struct.unpack_from(endian + "H", data, 0x3C)[0]
        sh_fmt = endian + "IIQQQQIIQQ"
    else:
        e_shoff = struct.unpack_from(endian + "I", data, 0x20)[0]
        e_shentsize = struct.unpack_from(endian + "H", data, 0x2E)[0]
        e_shnum = struct.unpack_from(endian + "H", data, 0x30)[0]
        sh_fmt = endian + "IIIIIIIIII"
    shsize = 64 if bits == 64 else 40
    if not e_shoff or not e_shnum or e_shoff + e_shnum * e_shentsize > len(data):
        return set(), set()
    secs = []
    for i in range(e_shnum):
        f = struct.unpack_from(sh_fmt, data, e_shoff + i * e_shentsize)
        secs.append({"type": f[1], "offset": f[4], "size": f[5], "link": f[6], "entsize": f[9]})
    defined, undefined = set(), set()
    for sec in secs:
        if sec["type"] != 11:  # SHT_DYNSYM
            continue
        strsec = secs[sec["link"]] if sec["link"] < len(secs) else None
        if not strsec:
            continue
        entsize = sec["entsize"] or (24 if bits == 64 else 16)
        n = sec["size"] // entsize
        for i in range(n):
            off = sec["offset"] + i * entsize
            if off + entsize > len(data):
                break
            if bits == 64:
                st_name = struct.unpack_from(endian + "I", data, off)[0]
                st_shndx = struct.unpack_from(endian + "H", data, off + 6)[0]
            else:
                st_name = struct.unpack_from(endian + "I", data, off)[0]
                st_shndx = struct.unpack_from(endian + "H", data, off + 14)[0]
            if not st_name:
                continue
            base = strsec["offset"] + st_name
            end = data.find(b"\0", base)
            if end < 0:
                continue
            name = data[base:end].decode("utf-8", "replace")
            (defined if st_shndx != 0 else undefined).add(name)
    return defined, undefined


CPP_SYMBOL = re.compile(r"^(_Z|__cxa_|_Unwind_|__gxx_)")
# bionic libc itself provides these C++-ABI entry points; they are never bundled
LIBC_SYMBOLS = {"__cxa_atexit", "__cxa_finalize", "__cxa_thread_atexit_impl",
                "__cxa_demangle", "__cxa_get_exception_ptr"}

def elf_dynamic(data):
    """Return dict(needed=[], soname=?, rpath=[], loads=[], align=?, bits=?)"""
    out = {"needed": [], "rpath": [], "soname": None, "loads": [], "bits": None}
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    bits = 64 if data[4] == 2 else 32
    out["bits"] = bits
    endian = "<" if data[5] == 1 else ">"
    if bits == 64:
        e_phoff = struct.unpack_from(endian + "Q", data, 0x20)[0]
        e_phentsize = struct.unpack_from(endian + "H", data, 0x36)[0]
        e_phnum = struct.unpack_from(endian + "H", data, 0x38)[0]
        ph_fmt, ph_size = endian + "IIQQQQQQ", 56
        p_type_i, p_off_i, p_vaddr_i, p_filesz_i, p_align_i = 0, 2, 3, 5, 7
    else:
        e_phoff = struct.unpack_from(endian + "I", data, 0x1C)[0]
        e_phentsize = struct.unpack_from(endian + "H", data, 0x2A)[0]
        e_phnum = struct.unpack_from(endian + "H", data, 0x2C)[0]
        ph_fmt, ph_size = endian + "IIIIIIII", 32
        p_type_i, p_off_i, p_vaddr_i, p_filesz_i, p_align_i = 0, 1, 2, 4, 6
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + ph_size > len(data):
            break
        f = struct.unpack_from(ph_fmt, data, off)
        segs.append({"type": f[p_type_i], "off": f[p_off_i], "vaddr": f[p_vaddr_i],
                     "filesz": f[p_filesz_i], "align": f[p_align_i]})
    out["loads"] = [s for s in segs if s["type"] == PT_LOAD]
    dyn = next((s for s in segs if s["type"] == PT_DYNAMIC), None)
    if not dyn:
        return out

    def v2o(vaddr):
        for s in out["loads"]:
            if s["vaddr"] <= vaddr < s["vaddr"] + s["filesz"]:
                return s["off"] + (vaddr - s["vaddr"])
        return None

    entsize = 16 if bits == 64 else 8
    fmt = endian + ("qQ" if bits == 64 else "iI")
    pos, strtab = dyn["off"], None
    raw = []
    while pos + entsize <= len(data) and pos < dyn["off"] + dyn["filesz"]:
        tag, val = struct.unpack_from(fmt, data, pos)
        pos += entsize
        if tag == 0:
            break
        raw.append((tag, val))
        if tag == DT_STRTAB:
            strtab = v2o(val)
    if strtab is None:
        return out

    def s(idx):
        if idx < 0 or strtab + idx >= len(data):
            return None
        end = data.find(b"\0", strtab + idx)
        return data[strtab + idx:end].decode("utf-8", "replace")

    for tag, val in raw:
        if tag == DT_NEEDED:
            out["needed"].append(s(val))
        elif tag == DT_SONAME:
            out["soname"] = s(val)
        elif tag in (DT_RPATH, DT_RUNPATH):
            out["rpath"] += [p for p in (s(val) or "").split(":") if p]
    return out


# ---------------------------------------------------------- resources.arsc
RES_STRING_POOL, RES_TABLE, RES_TABLE_PACKAGE, RES_TABLE_TYPE = 0x0001, 0x0002, 0x0200, 0x0201
UTF8_FLAG = 0x100


def chunks(data, start, end):
    pos = start
    while pos + 8 <= end:
        ctype, hsize = struct.unpack_from("<HH", data, pos)
        csize = struct.unpack_from("<I", data, pos + 4)[0]
        if csize < 8:
            break
        yield ctype, pos, hsize, csize
        pos += csize


def string_pool(data, pos):
    _t, _h, csize = struct.unpack_from("<HHI", data, pos)
    count, _styles, flags, strings_start = struct.unpack_from("<IIII", data, pos + 8)
    utf8 = bool(flags & UTF8_FLAG)
    offs = struct.unpack_from("<%dI" % count, data, pos + 28)
    base = pos + strings_start
    out = []
    for o in offs:
        p = base + o
        try:
            if utf8:
                n = data[p]; p += 1
                if n & 0x80:
                    p += 1
                n = data[p]; p += 1
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | data[p]; p += 1
                out.append(data[p:p + n].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", data, p)[0]; p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]; p += 2
                out.append(data[p:p + n * 2].decode("utf-16-le", "replace"))
        except Exception:
            out.append("")
    return out


def arsc_facts(data):
    locales, strings = set(), []
    if len(data) < 12:
        return locales, strings
    _t, hsize, total = struct.unpack_from("<HHI", data, 0)
    for ctype, pos, chs, csize in chunks(data, hsize, min(total, len(data))):
        if ctype == RES_STRING_POOL and not strings:
            strings = string_pool(data, pos)
        elif ctype == RES_TABLE_PACKAGE:
            for t2, p2, h2, s2 in chunks(data, pos + chs, pos + csize):
                if t2 != RES_TABLE_TYPE:
                    continue
                cfg = p2 + 20
                if cfg + 12 > len(data):
                    continue
                lang = data[cfg + 8:cfg + 10]
                country = data[cfg + 10:cfg + 12]
                if lang == b"\0\0":
                    continue
                if lang[0] & 0x80:  # packed 3-letter code
                    code = "".join(chr(b & 0x7F) for b in lang)
                else:
                    code = lang.decode("ascii", "replace")
                locales.add(code + ("-" + country.decode("ascii", "replace") if country != b"\0\0" else ""))
    return locales, strings


# ------------------------------------------------------------------- AXML
RES_XML, RES_XML_START, RES_XML_END, RES_XML_RESOURCE_MAP = 0x0003, 0x0102, 0x0103, 0x0180
ATTR_IDS = {
    0x0101021B: "versionCode", 0x0101021C: "versionName", 0x0101020C: "minSdkVersion",
    0x01010270: "targetSdkVersion", 0x01010001: "label", 0x010104EA: "extractNativeLibs",
    0x0101000F: "debuggable", 0x01010003: "name", 0x01010010: "exported",
}


def axml(data):
    """Return (root_element_tree, resource_map)."""
    if len(data) < 8:
        return None, {}
    _t, hsize, total = struct.unpack_from("<HHI", data, 0)
    pool, resmap = [], {}
    stack, root = [], None
    for ctype, pos, chs, csize in chunks(data, hsize, min(total, len(data))):
        if ctype == RES_STRING_POOL:
            pool = string_pool(data, pos)
        elif ctype == RES_XML_RESOURCE_MAP:
            n = (csize - chs) // 4
            for i in range(n):
                resmap[struct.unpack_from("<I", data, pos + chs + i * 4)[0]] = i
        elif ctype == RES_XML_START:
            p = pos + chs
            _ns, name_i, a_start, a_size, a_count = struct.unpack_from("<IIHHH", data, p)
            node = {"name": pool[name_i] if name_i < len(pool) else "?",
                    "attrs": {}, "children": []}
            base = p + a_start
            for i in range(a_count):
                ap = base + i * a_size
                ans, aname, araw, _sz, _r0, dtype, dval = struct.unpack_from("<IIIHBBI", data, ap)
                key = ATTR_IDS.get(aname) or (pool[aname] if aname < len(pool) else "?")
                if dtype == 0x03 and dval < len(pool):
                    val = pool[dval]
                elif dtype == 0x12:
                    val = bool(dval)
                elif dtype in (0x10, 0x11):
                    val = dval
                elif dtype == 0x01:
                    val = "ref:0x%08x" % dval
                else:
                    val = ("raw:" + pool[araw]) if araw < len(pool) else str(dval)
                node["attrs"][key] = val
            if stack:
                stack[-1]["children"].append(node)
            else:
                root = node
            stack.append(node)
        elif ctype == RES_XML_END:
            if stack:
                stack.pop()
    return root, resmap


def walk(node):
    yield node
    for c in node.get("children", []):
        yield from walk(c)


# ------------------------------------------------------------------ checks
def check_urls(r, z, names):
    """HEAD every absolute https URL baked into dex/resources. A dead or renamed
    host is a first-run failure that no emulator is needed to find."""
    import urllib.request, urllib.error, re as _re
    urls = set()
    for n in names:
        if n.endswith(".dex") or n in ("resources.arsc", "AndroidManifest.xml"):
            for m in _re.finditer(rb"https://[A-Za-z0-9\.\-_/:%?=&~+]{6,120}", z.read(n)):
                urls.add(m.group(0).decode("ascii", "replace"))
    if not urls:
        r.info("urls", "no absolute https URL baked in (nothing to probe)")
        return
    for u in sorted(urls)[:12]:
        req = urllib.request.Request(u, method="HEAD", headers={"User-Agent": "apk-preflight"})
        try:
            opener = urllib.request.build_opener(type("NoRedirect", (urllib.request.HTTPRedirectHandler,),
                                                      {"redirect_request": lambda *a, **k: None}))
            with opener.open(req, timeout=15) as resp:
                r.ok("urls", "%s -> HTTP %s" % (u, resp.status))
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location") if e.headers else None
            if loc and 300 <= e.code < 400:
                if loc.rstrip("/") != u.rstrip("/"):
                    r.warn("urls", "%s -> HTTP %s, redirected to %s: the app depends on someone "
                                   "else's redirect staying alive (the host has already renamed "
                                   "this repo once)" % (u, e.code, loc))
                else:
                    r.ok("urls", "%s -> HTTP %s" % (u, e.code))
            elif e.code in (401, 403):
                r.warn("urls", "%s -> HTTP %s (gated/private; the app may not be able to download)" % (u, e.code))
            else:
                r.fail("urls", "%s -> HTTP %s: first-run download would fail" % (u, e.code))
        except Exception as e:
            r.warn("urls", "%s -> unreachable from here (%s)" % (u, e))


class Report:
    def __init__(self):
        self.items = []
        self.facts = {}

    def add(self, level, code, msg):
        self.items.append({"level": level, "code": code, "message": msg})

    def fail(self, c, m): self.add("FAIL", c, m)
    def warn(self, c, m): self.add("WARN", c, m)
    def ok(self, c, m): self.add("OK", c, m)
    def info(self, c, m): self.add("INFO", c, m)

    @property
    def failed(self):
        return [i for i in self.items if i["level"] == "FAIL"]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Static preflight gate for an Android APK")
    ap.add_argument("apk")
    ap.add_argument("--abi", default="arm64-v8a", help="target device ABI (default arm64-v8a)")
    ap.add_argument("--device-api", type=int, default=34, help="target device API level (default 34)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--check-urls", action="store_true",
                    help="network probe of every https URL baked into the APK (catches a dead "
                         "model/content host that breaks the app on first run)")
    a = ap.parse_args(argv)
    r = Report()
    try:
        z = zipfile.ZipFile(a.apk)
    except Exception as e:
        r.fail("zip", "cannot open as zip: %s" % e)
        emit(r, a.json); return 1
    names = z.namelist()
    blob = open(a.apk, "rb").read()

    # 1. structure + signature
    for req in ("AndroidManifest.xml", "resources.arsc"):
        (r.ok if req in names else r.fail)("structure", "%s present" % req if req in names else "missing %s" % req)
    if not any(n.startswith("classes") and n.endswith(".dex") for n in names):
        r.fail("structure", "no classes*.dex")
    if b"APK Sig Block 42" in blob:
        r.ok("signature", "APK Signing Block v2+ present")
    elif any(n.startswith("META-INF/") and n.endswith((".RSA", ".EC", ".DSA")) for n in names):
        r.warn("signature", "only v1 (JAR) signature found; Android 11+ prefers v2+")
    else:
        r.fail("signature", "APK is not signed; it will not install")

    # 2. manifest
    man = z.read("AndroidManifest.xml")
    root, _ = axml(man)
    pkg = sdk_min = sdk_tgt = None
    extract = None
    launcher = tts_service = False
    label = None
    debuggable = None
    if root and root["name"] == "manifest":
        pkg = root["attrs"].get("package")
        for n in walk(root):
            nm = n["name"]
            if nm == "uses-sdk":
                sdk_min = n["attrs"].get("minSdkVersion", sdk_min)
                sdk_tgt = n["attrs"].get("targetSdkVersion", sdk_tgt)
            elif nm == "application":
                extract = n["attrs"].get("extractNativeLibs", extract)
                label = n["attrs"].get("label", label)
                debuggable = n["attrs"].get("debuggable", debuggable)
            elif nm == "action":
                v = n["attrs"].get("name")
                if v == "android.intent.category.LAUNCHER":
                    launcher = True
                if v == "android.intent.action.TTS_SERVICE":
                    tts_service = True
            elif nm == "category":
                if n["attrs"].get("name") == "android.intent.category.LAUNCHER":
                    launcher = True
        r.facts.update({"package": pkg, "version_name": root["attrs"].get("versionName"),
                        "version_code": root["attrs"].get("versionCode"),
                        "min_sdk": sdk_min, "target_sdk": sdk_tgt,
                        "extract_native_libs": extract})
        for n in walk(root):
            if n["name"] != "activity" or not n["attrs"].get("name"):
                continue
            for f in n.get("children", []):
                if f["name"] != "intent-filter":
                    continue
                acts = {c["attrs"].get("name") for c in f.get("children", []) if c["name"] == "action"}
                cats = {c["attrs"].get("name") for c in f.get("children", []) if c["name"] == "category"}
                if ("android.intent.action.MAIN" in acts
                        and "android.intent.category.LAUNCHER" in cats):
                    r.facts["launcher_activity"] = "%s/%s" % (pkg, n["attrs"]["name"].lstrip("."))
        r.info("manifest", "package=%s versionName=%s versionCode=%s" % (
            pkg, root["attrs"].get("versionName"), root["attrs"].get("versionCode")))
        r.info("manifest", "minSdk=%s targetSdk=%s extractNativeLibs=%s debuggable=%s label=%s" % (
            sdk_min, sdk_tgt, extract, debuggable, label))
        fname_ver = re.findall(r"\d+\.\d+(?:\.\d+)*", os.path.basename(a.apk))
        vn = str(root["attrs"].get("versionName") or "")
        if fname_ver and vn and fname_ver[0] != vn:
            r.warn("version", "file name says %s but the manifest says versionName=%s versionCode=%s: "
                              "the update the user sees is the manifest one" %
                   (fname_ver[0], vn, root["attrs"].get("versionCode")))
        if launcher:
            r.ok("manifest", "has a LAUNCHER activity (the app can be opened)")
        else:
            r.fail("manifest", "no LAUNCHER activity: tapping the icon opens nothing")
        if debuggable:
            r.warn("manifest", "android:debuggable=true in a build meant for users")
        if isinstance(sdk_min, int) and sdk_min > a.device_api:
            r.fail("manifest", "minSdk %s > device API %s: INSTALL_FAILED_OLDER_SDK" % (sdk_min, a.device_api))
        if isinstance(sdk_tgt, int) and sdk_tgt < 30:
            r.warn("manifest", "targetSdk %s is old; Android 12+ may refuse install or apply compat" % sdk_tgt)
        if not launcher and tts_service:
            r.info("manifest", "declares a TTS engine service (Settings > TTS output must list it)")
    else:
        r.fail("manifest", "could not parse AndroidManifest.xml")

    # 3. ABIs
    libs = {}
    for n in names:
        parts = n.split("/")
        if len(parts) == 3 and parts[0] == "lib" and n.endswith(".so"):
            libs.setdefault(parts[1], {})[parts[2]] = n
    if not libs:
        r.ok("abi", "no native libraries at all: pure Java/Kotlin APK, installs on any ABI")
    else:
        r.info("abi", "ABIs in APK: %s" % ", ".join(sorted(libs)))
        r.facts["abis"] = sorted(libs)
        if a.abi not in libs:
            r.fail("abi", "APK has no %s libs; on the target device install fails with "
                          "INSTALL_FAILED_NO_MATCHING_ABIS" % a.abi)
        else:
            r.ok("abi", "%s present (target device)" % a.abi)

    # 4/5/6/7 per-ABI ELF checks
    for abi, files in sorted(libs.items()):
        bundled = set(files)
        exported = {}
        for fname, path in files.items():
            try:
                exported[fname] = elf_symbols(z.read(path))[0]
            except Exception:
                exported[fname] = set()
        all_exported = set().union(*exported.values()) if exported else set()
        for fname, path in sorted(files.items()):
            try:
                need = elf_dynamic(z.read(path))["needed"]
            except Exception:
                need = []
            if any(n not in bundled and n not in SYSTEM_LIBS for n in need):
                continue  # the missing-library FAIL already covers this file
            try:
                _d, undef = elf_symbols(z.read(path))
            except Exception:
                undef = set()
            for sym in sorted(undef):
                if sym in LIBC_SYMBOLS:
                    continue
                if CPP_SYMBOL.match(sym) and sym not in all_exported:
                    r.fail("symbol", "%s/%s needs C++ symbol %s that no bundled lib exports: "
                                      "dlopen fails with \"cannot locate symbol\"" % (abi, fname, sym))
        for fname, path in sorted(files.items()):
            data = z.read(path)
            try:
                d = elf_dynamic(data)
            except Exception as e:
                r.fail("elf", "%s/%s: unreadable ELF (%s)" % (abi, fname, e))
                continue
            missing = [n for n in d["needed"] if n not in bundled and n not in SYSTEM_LIBS]
            for m in missing:
                extra = ""
                if m in MUST_BUNDLE:
                    extra = ("  <-- ships only if the app bundles it; this is the classic "
                             "\"dlopen failed: library %s not found\"" % m)
                r.fail("dlopen", "%s/%s needs %s, which is neither bundled nor a system lib%s"
                       % (abi, fname, m, extra))
            if not missing:
                r.ok("dlopen", "%s/%s: all DT_NEEDED resolved (%s)" % (
                    abi, fname, ", ".join(d["needed"]) or "none"))
            for rp in d["rpath"]:
                if not rp.startswith("/data") and not rp.startswith("$ORIGIN"):
                    r.warn("rpath", "%s/%s RPATH %s (outside the APK; ignored on Android anyway)"
                           % (abi, fname, rp))
            if abi == "arm64-v8a":
                aligns = {s["align"] for s in d["loads"]}
                if aligns and min(aligns) < 0x4000:
                    r.warn("page16k", "%s/%s PT_LOAD align %s < 16 KB: Android 15+ 16 KB-page "
                                      "devices can refuse to load it" % (abi, fname,
                                                                        hex(min(aligns))))

    # extractNativeLibs vs compression/alignment
    lib_entries = [i for i in z.infolist() if i.filename.startswith("lib/") and i.filename.endswith(".so")]
    if extract is False:
        bad_c = [i.filename for i in lib_entries if i.compress_type != zipfile.ZIP_STORED]
        if bad_c:
            r.fail("nativeLibs", "extractNativeLibs=false but compressed .so: %s" % ", ".join(bad_c[:4]))
        bad_a = []
        for i in lib_entries:
            with open(a.apk, "rb") as fh:
                fh.seek(i.header_offset)
                h = fh.read(30)
                if len(h) == 30:
                    nlen, elen = struct.unpack_from("<HH", h, 26)
                    off = i.header_offset + 30 + nlen + elen
                    if off % 4096:
                        bad_a.append(i.filename)
        if bad_a:
            r.warn("nativeLibs", "extractNativeLibs=false but .so not 4096-aligned in zip: %s"
                   % ", ".join(bad_a[:4]))
    elif extract is True:
        r.info("nativeLibs", "extractNativeLibs=true (libs unpacked at install)")

    # 8. UI language
    try:
        locales, strings = arsc_facts(z.read("resources.arsc"))
    except Exception as e:
        locales, strings = set(), []
        r.warn("i18n", "could not read resources.arsc (%s)" % e)
    r.info("i18n", "locales in resources.arsc: %s" % (", ".join(sorted(locales)) or "none (default only)"))
    arabic_res = sum(1 for s in strings if any("\u0600" <= ch <= "\u06FF" for ch in s))
    arabic_dex = 0
    for n in names:
        if n.startswith("classes") and n.endswith(".dex"):
            b = z.read(n)
            i = 0
            while i < len(b) - 1:
                if b[i] in (0xD8, 0xD9) and 0x80 <= b[i + 1] <= 0xBF:
                    arabic_dex += 1
                    i += 2
                else:
                    i += 1
    r.info("i18n", "Arabic text found: %d resource strings, %d DEX byte-pairs" % (arabic_res, arabic_dex))
    latin_res = sum(1 for s in strings
                    if s.strip() and not any("\u0600" <= ch <= "\u06FF" for ch in s)
                    and len(s) > 3 and not s.startswith("res/") and " " in s)
    has_ar_locale = any(l.split("-")[0] == "ar" for l in locales)
    if has_ar_locale:
        r.ok("i18n", "Arabic locale present in resources")
    elif arabic_res >= 5 and arabic_res >= latin_res:
        r.ok("i18n", "default UI strings are Arabic (%d Arabic, %d English-looking): "
                     "Arabic shows on his phone" % (arabic_res, latin_res))
    elif arabic_res >= 5:
        r.warn("i18n", "mixed UI strings: %d Arabic vs %d English-looking. Default has no locale "
                       "qualifier, so check which one the device actually picks"
               % (arabic_res, latin_res))
    else:
        r.fail("i18n", "almost no Arabic strings (%d) and no ar locale: the UI will be English "
                       "on the owner's phone (he needs Arabic)" % arabic_res)
    if a.check_urls:
        check_urls(r, z, names)

    emit(r, a.json)
    return 1 if r.failed else 0


def emit(r, as_json):
    if as_json:
        print(json.dumps({"verdict": "FAIL" if r.failed else "PASS",
                          "fail_count": len(r.failed), "facts": r.facts,
                          "items": r.items}, ensure_ascii=False, indent=2))
        return
    order = {"FAIL": 0, "WARN": 1, "OK": 2, "INFO": 3}
    for i in sorted(r.items, key=lambda x: (order[x["level"]], x["code"])):
        print("[%-4s] %-11s %s" % (i["level"], i["code"], i["message"]))
    print("\nVERDICT: %s (%d FAIL, %d WARN)" % (
        "FAIL" if r.failed else "PASS", len(r.failed),
        len([i for i in r.items if i["level"] == "WARN"])))


if __name__ == "__main__":
    sys.exit(main())
