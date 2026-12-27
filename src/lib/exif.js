import zlib from "node:zlib";

/* ------------------------------- TIFF / EXIF ------------------------------ */

const EXIF_TAGS = {
  0x0100: "ImageWidth", 0x0101: "ImageLength", 0x0102: "BitsPerSample", 0x0103: "Compression", 0x0106: "PhotometricInterpretation",
  0x010e: "ImageDescription", 0x010f: "Make", 0x0110: "Model", 0x0112: "Orientation", 0x011a: "XResolution", 0x011b: "YResolution",
  0x011c: "PlanarConfiguration", 0x0128: "ResolutionUnit", 0x0131: "Software", 0x0132: "DateTime", 0x013b: "Artist",
  0x013e: "WhitePoint", 0x013f: "PrimaryChromaticities", 0x0211: "YCbCrCoefficients", 0x0213: "YCbCrPositioning", 0x0214: "ReferenceBlackWhite",
  0x8298: "Copyright", 0x829a: "ExposureTime", 0x829d: "FNumber", 0x8769: "ExifIFDPointer", 0x8822: "ExposureProgram",
  0x8824: "SpectralSensitivity", 0x8825: "GPSInfoIFDPointer", 0x8827: "ISO", 0x8828: "OECF", 0x8830: "SensitivityType",
  0x8832: "RecommendedExposureIndex", 0x9000: "ExifVersion", 0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized",
  0x9010: "OffsetTime", 0x9011: "OffsetTimeOriginal", 0x9012: "OffsetTimeDigitized", 0x9101: "ComponentsConfiguration",
  0x9102: "CompressedBitsPerPixel", 0x9201: "ShutterSpeedValue", 0x9202: "ApertureValue", 0x9203: "BrightnessValue",
  0x9204: "ExposureBiasValue", 0x9205: "MaxApertureValue", 0x9206: "SubjectDistance", 0x9207: "MeteringMode", 0x9208: "LightSource",
  0x9209: "Flash", 0x920a: "FocalLength", 0x9214: "SubjectArea", 0x927c: "MakerNote", 0x9286: "UserComment", 0x9290: "SubSecTime",
  0x9291: "SubSecTimeOriginal", 0x9292: "SubSecTimeDigitized", 0xa000: "FlashPixVersion", 0xa001: "ColorSpace",
  0xa002: "ExifImageWidth", 0xa003: "ExifImageHeight", 0xa004: "RelatedSoundFile", 0xa005: "InteropIFDPointer", 0xa20b: "FlashEnergy",
  0xa20e: "FocalPlaneXResolution", 0xa20f: "FocalPlaneYResolution", 0xa210: "FocalPlaneResolutionUnit", 0xa215: "ExposureIndex",
  0xa217: "SensingMethod", 0xa300: "FileSource", 0xa301: "SceneType", 0xa302: "CFAPattern", 0xa401: "CustomRendered",
  0xa402: "ExposureMode", 0xa403: "WhiteBalance", 0xa404: "DigitalZoomRatio", 0xa405: "FocalLengthIn35mmFilm",
  0xa406: "SceneCaptureType", 0xa407: "GainControl", 0xa408: "Contrast", 0xa409: "Saturation", 0xa40a: "Sharpness",
  0xa40c: "SubjectDistanceRange", 0xa420: "ImageUniqueID", 0xa430: "CameraOwnerName", 0xa431: "BodySerialNumber",
  0xa432: "LensSpecification", 0xa433: "LensMake", 0xa434: "LensModel", 0xa435: "LensSerialNumber", 0xa460: "CompositeImage",
  0xa500: "Gamma", 0xc4a5: "PrintIM", 0xea1c: "Padding", 0x9c9b: "XPTitle", 0x9c9c: "XPComment", 0x9c9d: "XPAuthor", 0x9c9e: "XPKeywords", 0x9c9f: "XPSubject",
};

const GPS_TAGS = {
  0: "GPSVersionID", 1: "GPSLatitudeRef", 2: "GPSLatitude", 3: "GPSLongitudeRef", 4: "GPSLongitude", 5: "GPSAltitudeRef",
  6: "GPSAltitude", 7: "GPSTimeStamp", 8: "GPSSatellites", 9: "GPSStatus", 10: "GPSMeasureMode", 11: "GPSDOP",
  12: "GPSSpeedRef", 13: "GPSSpeed", 14: "GPSTrackRef", 15: "GPSTrack", 16: "GPSImgDirectionRef", 17: "GPSImgDirection",
  18: "GPSMapDatum", 23: "GPSDestLatitudeRef", 24: "GPSDestLatitude", 25: "GPSDestLongitudeRef", 26: "GPSDestLongitude",
  27: "GPSProcessingMethod", 28: "GPSAreaInformation", 29: "GPSDateStamp", 30: "GPSDifferential", 31: "GPSHPositioningError",
};

function readIfd(buf, tiffStart, ifdOffset, le) {
  const u16 = (o) => (le ? buf.readUInt16LE(o) : buf.readUInt16BE(o));
  const u32 = (o) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
  const i32 = (o) => (le ? buf.readInt32LE(o) : buf.readInt32BE(o));
  const base = tiffStart + ifdOffset;
  if (base + 2 > buf.length) return new Map();
  const count = u16(base);
  const map = new Map();
  if (count > 4000) return map;
  const TYPE_SIZE = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8 };
  for (let i = 0; i < count; i++) {
    const e = base + 2 + i * 12;
    if (e + 12 > buf.length) break;
    const tag = u16(e);
    const type = u16(e + 2);
    const n = u32(e + 4);
    const size = (TYPE_SIZE[type] || 1) * n;
    if (n > 5000000) continue;
    let vo = e + 8;
    if (size > 4) vo = tiffStart + u32(e + 8);
    if (vo < 0 || vo + size > buf.length) continue;
    const vals = [];
    const readOne = (o) => {
      switch (type) {
        case 1: case 7: return buf[o];
        case 2: return null;
        case 3: return u16(o);
        case 4: return u32(o);
        case 5: { const d = u32(o + 4); return { num: u32(o), den: d, value: d ? u32(o) / d : 0 }; }
        case 9: return i32(o);
        case 10: { const d = i32(o + 4); return { num: i32(o), den: d, value: d ? i32(o) / d : 0 }; }
        default: return buf[o];
      }
    };
    if (type === 2) {
      let s = buf.subarray(vo, vo + n).toString("utf8");
      const z = s.indexOf("\0");
      if (z >= 0) s = s.slice(0, z);
      map.set(tag, s);
    } else if (type === 7) {
      // UNDEFINED: keep raw bytes (ExifVersion, UserComment, GPSTimeStamp...) so callers decode them properly.
      if (n > 512) map.set(tag, `(binary blob: ${n} bytes)`);
      else map.set(tag, Buffer.from(buf.subarray(vo, vo + n)));
    } else if (type === 1 && n > 4) {
      map.set(tag, Buffer.from(buf.subarray(vo, vo + n)));
    } else {
      for (let k = 0; k < Math.min(n, 64); k++) vals.push(readOne(vo + k * (TYPE_SIZE[type] || 1)));
      map.set(tag, n === 1 ? vals[0] : vals);
    }
  }
  return map;
}

function decodeUserComment(v) {
  if (Buffer.isBuffer(v)) {
    const head = v.subarray(0, 8).toString("latin1");
    if (head.startsWith("UNICODE")) return v.subarray(8).toString("utf16le").replace(/\0+$/g, "").trim();
    v = v.toString("latin1");
  } else if (Array.isArray(v)) {
    v = Buffer.from(v.map((x) => Number(x) & 0xff)).toString("latin1");
  }
  if (typeof v !== "string") return v;
  return v.replace(/^ASCII\0+/i, "").replace(/^\0+/, "").replace(/\0+$/, "").trim();
}

function simplify(map, dict) {
  const out = {};
  for (const [tag, val] of map.entries()) {
    const name = dict[tag];
    if (!name) continue;
    if (["MakerNote", "PrintIM", "Padding", "ExifIFDPointer", "GPSInfoIFDPointer", "InteropIFDPointer"].includes(name)) continue;
    let v = val;
    if (Buffer.isBuffer(v)) {
      if (name === "UserComment") v = decodeUserComment(v);
      else if (/^XP/.test(name)) v = v.toString("utf16le").replace(/\0+$/g, "").trim();
      else {
        const txt = v.toString("latin1").replace(/\0+$/g, "");
        v = txt.length && /^[\x09\x0a\x0d\x20-\x7e]*$/.test(txt) ? txt.trim() : v.toString("hex");
      }
    } else if (Array.isArray(v) && /^XP/.test(name)) {
      v = Buffer.from(v.map((x) => Number(x) & 0xff)).toString("utf16le").replace(/\0+$/g, "").trim();
    } else if (typeof v === "string") {
      v = name === "UserComment" ? decodeUserComment(v) : v.replace(/\0+$/g, "").trim();
    }
    out[name] = v;
  }
  return out;
}

export function parseTiff(buf, tiffStart = 0) {
  if (tiffStart + 8 > buf.length) return null;
  const bo = buf.subarray(tiffStart, tiffStart + 2).toString("latin1");
  const le = bo === "II";
  if (!le && bo !== "MM") return null;
  const u16 = (o) => (le ? buf.readUInt16LE(o) : buf.readUInt16BE(o));
  const u32 = (o) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
  if (u16(tiffStart + 2) !== 42) return null;
  const ifd0Off = u32(tiffStart + 4);
  const ifd0 = readIfd(buf, tiffStart, ifd0Off, le);
  const result = { byte_order: le ? "little-endian (II)" : "big-endian (MM)", ifd0: simplify(ifd0, EXIF_TAGS), raw_tags: {} };
  const exifPtr = ifd0.get(0x8769);
  if (typeof exifPtr === "number" && exifPtr > 0) {
    const exif = readIfd(buf, tiffStart, exifPtr, le);
    result.exif = simplify(exif, EXIF_TAGS);
    for (const k of Object.keys(result.exif)) result.raw_tags[k] = result.exif[k];
    if (exif.has(0x927c)) result.exif.MakerNote = `(${typeof exif.get(0x927c) === "string" ? exif.get(0x927c) : "present"})`;
    // raw versions of key fields for reporter
    if (exif.has(0x9000)) result.exif.ExifVersion = bytesToAscii(exif.get(0x9000));
    if (exif.has(0x829a) && typeof exif.get(0x829a) === "object") result.exif.ExposureTime = `${exif.get(0x829a).num}/${exif.get(0x829a).den} (${round(exif.get(0x829a).value, 5)} s)`;
    if (exif.has(0x829d) && typeof exif.get(0x829d) === "object") result.exif.FNumber = `f/${round(exif.get(0x829d).value, 2)}`;
    if (exif.has(0x920a) && typeof exif.get(0x920a) === "object") result.exif.FocalLength = `${round(exif.get(0x920a).value, 2)} mm`;
    if (exif.has(0x9204) && typeof exif.get(0x9204) === "object") result.exif.ExposureBiasValue = `${round(exif.get(0x9204).value, 2)} EV`;
  }
  const gpsPtr = ifd0.get(0x8825);
  if (typeof gpsPtr === "number" && gpsPtr > 0) {
    const gps = readIfd(buf, tiffStart, gpsPtr, le);
    const g = simplify(gps, GPS_TAGS);
    const lat = dmsToDecimal(gps.get(2), gps.get(1));
    const lon = dmsToDecimal(gps.get(4), gps.get(3));
    if (lat != null && lon != null) {
      g.decimal_latitude = lat;
      g.decimal_longitude = lon;
      g.google_maps_url = `https://www.google.com/maps?q=${lat},${lon}`;
      g.osm_url = `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=16/${lat}/${lon}`;
    }
    if (typeof gps.get(6) === "object" && gps.get(6)) g.GPSAltitude = `${round(gps.get(6).value, 2)} m${gps.get(5) === 1 ? " below sea level" : ""}`;
    const t = gps.get(7);
    if (Array.isArray(t) && t.length >= 3) g.GPSTimeStamp = t.map((x) => x?.value ?? x).map((n) => String(Math.floor(n)).padStart(2, "0")).join(":");
    result.gps = g;
  }
  return result;
}

function bytesToAscii(v) {
  if (typeof v === "string") return v.replace(/\0+$/g, "");
  if (Buffer.isBuffer(v)) return v.toString("latin1").replace(/\0+$/g, "");
  if (Array.isArray(v)) return v.map((b) => (typeof b === "number" && Number.isFinite(b) ? String.fromCharCode(b) : typeof b === "string" ? b : "")).join("").replace(/\0/g, "");
  return v;
}

function round(n, d = 2) {
  const m = 10 ** d;
  return Math.round(Number(n) * m) / m;
}

function dmsToDecimal(dms, ref) {
  if (!Array.isArray(dms) || dms.length < 3) return null;
  const parts = dms.map((x) => (x && typeof x === "object" ? x.value : Number(x)));
  if (parts.some((x) => !Number.isFinite(x))) return null;
  let dec = parts[0] + parts[1] / 60 + parts[2] / 3600;
  const r = String(ref || "").toUpperCase();
  if (r === "S" || r === "W") dec = -dec;
  return Math.round(dec * 1e7) / 1e7;
}

/* ---------------------------------- JPEG ---------------------------------- */

export function parseJpeg(buf) {
  const out = { format: "JPEG", exif: null, comments: [], xmp: null, jfif: null, segments: [] };
  let i = 2;
  while (i + 4 <= buf.length) {
    if (buf[i] !== 0xff) { i++; continue; }
    let marker = buf[i + 1];
    while (marker === 0xff) { i++; marker = buf[i + 1]; }
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { i += 2; continue; }
    if (marker === 0xda || marker === 0xd9) break;
    const len = buf.readUInt16BE(i + 2);
    const start = i + 4;
    const end = Math.min(i + 2 + len, buf.length);
    if (end <= start) break;
    const seg = buf.subarray(start, end);
    out.segments.push({ marker: `0x${marker.toString(16).padStart(2, "0")}`, bytes: len });
    if (marker === 0xe0 && seg.subarray(0, 5).toString("latin1") === "JFIF\0") {
      out.jfif = { version: `${seg[5]}.${seg[6]}`, units: seg[7], x_density: seg.readUInt16BE(8), y_density: seg.readUInt16BE(10) };
    } else if (marker === 0xe1) {
      if (seg.subarray(0, 6).toString("latin1") === "Exif\0\0") {
        try { out.exif = parseTiff(buf, start + 6); } catch (e) { out.exif_error = e.message; }
      } else if (seg.subarray(0, 29).toString("latin1").startsWith("http://ns.adobe.com/xap/1.0/")) {
        out.xmp = seg.subarray(29).toString("utf8").slice(0, 6000);
      }
    } else if (marker === 0xfe) {
      out.comments.push(seg.toString("utf8").slice(0, 500));
    }
    i += 2 + len;
    if (i <= 0 || i >= buf.length) break;
  }
  return out;
}

/* ----------------------------------- PNG ---------------------------------- */

export function parsePng(buf) {
  const out = { format: "PNG", chunks: [], text: {}, exif: null };
  let i = 8;
  while (i + 8 <= buf.length) {
    const len = buf.readUInt32BE(i);
    const type = buf.subarray(i + 4, i + 8).toString("latin1");
    const start = i + 8;
    const end = start + len;
    if (end + 4 > buf.length || len > 20_000_000) break;
    const data = buf.subarray(start, end);
    out.chunks.push({ type, bytes: len });
    try {
      if (type === "IHDR" && len >= 13) {
        out.ihdr = { width: data.readUInt32BE(0), height: data.readUInt32BE(4), bit_depth: data[8], color_type: data[9], compression: data[10], filter: data[11], interlace: data[12] };
      } else if (type === "tEXt") {
        const z = data.indexOf(0);
        if (z > 0) out.text[data.subarray(0, z).toString("latin1")] = data.subarray(z + 1).toString("utf8").slice(0, 1000);
      } else if (type === "zTXt") {
        const z = data.indexOf(0);
        if (z > 0) {
          const key = data.subarray(0, z).toString("latin1");
          try { out.text[key] = zlib.inflateSync(data.subarray(z + 2)).toString("utf8").slice(0, 1000); } catch { /* noop */ }
        }
      } else if (type === "iTXt") {
        const z = data.indexOf(0);
        if (z > 0) {
          const key = data.subarray(0, z).toString("latin1");
          const compFlag = data[z + 1];
          let p = z + 3;
          const langEnd = data.indexOf(0, p);
          if (langEnd < 0) throw new Error("bad iTXt");
          const transEnd = data.indexOf(0, langEnd + 1);
          if (transEnd < 0) throw new Error("bad iTXt");
          const textBuf = data.subarray(transEnd + 1);
          const text = compFlag === 1 ? zlib.inflateSync(textBuf).toString("utf8") : textBuf.toString("utf8");
          out.text[key] = text.slice(0, 1500);
        }
      } else if (type === "eXIf") {
        out.exif = parseTiff(data, 0);
      } else if (type === "tIME" && len >= 7) {
        out.last_modified = `${data.readUInt16BE(0)}-${String(data[2]).padStart(2, "0")}-${String(data[3]).padStart(2, "0")}T${String(data[4]).padStart(2, "0")}:${String(data[5]).padStart(2, "0")}:${String(data[6]).padStart(2, "0")}Z`;
      } else if (type === "pHYs" && len >= 9) {
        out.pixels_per_unit = { x: data.readUInt32BE(0), y: data.readUInt32BE(4), unit: data[8] === 1 ? "metre" : "unknown" };
      } else if (type === "IEND") break;
    } catch { /* skip malformed chunk */ }
    if (out.chunks.length > 100) break;
    i = end + 4;
  }
  return out;
}
