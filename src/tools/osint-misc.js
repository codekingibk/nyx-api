import { defineTool } from "../registry.js";
import { fetchJson, fetchText } from "../lib/http.js";
import { errMessage, truncate } from "../lib/util.js";

/* -------------------------------- mac_lookup ------------------------------ */

const LOCAL_OUI = {
  "000569": "VMware", "000C29": "VMware", "001C14": "VMware", "005056": "VMware",
  "00155D": "Microsoft Hyper-V", "00125A": "Microsoft (Hyper-V/Wi-Fi)", "000D3A": "Microsoft Azure", "0017FA": "Microsoft",
  "080027": "Oracle VirtualBox", "0A0027": "Oracle VirtualBox (host-only)", "525400": "QEMU/KVM (Xen)", "00163E": "Xen",
  "001A11": "Google", "3C5AB4": "Google", "F4F5D8": "Google", "546009": "Google Cloud", "42D4E0": "Google Chromecast",
  "DCA632": "Raspberry Pi Foundation", "B827EB": "Raspberry Pi Foundation", "E45F01": "Raspberry Pi Foundation", "2CCF67": "Raspberry Pi Trading",
  "001B63": "Apple", "3C22FB": "Apple", "F01898": "Apple", "A4F1E8": "Apple", "D0817A": "Apple", "F0766F": "Apple", "BC52B7": "Apple", "8863DF": "Apple", "68967B": "Apple", "C42C03": "Apple", "109ADD": "Apple",
  "001C42": "Parallels Inc", "001B21": "Intel", "3C970E": "Wistron (Intel)", "001E67": "Intel", "A0A8CD": "Intel", "F8F21E": "Intel",
  "001DD8": "Microsoft", "001DD9": "Microsoft", "0025AE": "Microsoft", "0050F2": "Microsoft", "281878": "Microsoft", "7C1E52": "Microsoft", "C83F26": "Microsoft", "DC9840": "Microsoft",
  "000C42": "Routerboard.com (MikroTik)", "4C5E0C": "Routerboard.com (MikroTik)", "6C3B6B": "Routerboard.com (MikroTik)", "744D28": "Routerboard.com (MikroTik)", "B869F4": "Routerboard.com (MikroTik)", "D4CA6D": "Routerboard.com (MikroTik)", "E48D8C": "Routerboard.com (MikroTik)", "18FD74": "Routerboard.com (MikroTik)",
  "00000C": "Cisco Systems", "000142": "Cisco Systems", "000143": "Cisco Systems", "000164": "Cisco Systems", "0001C7": "Cisco Systems", "000216": "Cisco Systems", "001007": "Cisco Systems", "00100B": "Cisco Systems", "001011": "Cisco Systems", "001029": "Cisco Systems", "0010A6": "Cisco Systems", "0010F6": "Cisco Systems", "001192": "Cisco Systems", "0011BB": "Cisco Systems", "0013C4": "Cisco Systems", "0015C6": "Cisco Systems", "0017DF": "Cisco Systems", "0019E7": "Cisco Systems", "001B0C": "Cisco Systems", "001B2A": "Cisco Systems", "001B67": "Cisco Systems", "001C0E": "Cisco Systems", "001C57": "Cisco Systems", "001D45": "Cisco Systems", "001E13": "Cisco Systems", "001F6C": "Cisco Systems", "0021A0": "Cisco Systems", "002290": "Cisco Systems", "00235D": "Cisco Systems", "0024C3": "Cisco Systems", "0025B4": "Cisco Systems", "0026CB": "Cisco Systems", "005080": "Cisco Systems", "0050A2": "Cisco Systems", "0050D1": "Cisco Systems", "0050E2": "Cisco Systems", "0050F0": "Cisco Systems", "0090A6": "Cisco Systems", "0090BF": "Cisco Systems", "0090D9": "Cisco Systems", "00D058": "Cisco Systems", "00D0BA": "Cisco Systems", "00D0BC": "Cisco Systems", "00D0C0": "Cisco Systems", "00D0FF": "Cisco Systems", "00E014": "Cisco Systems", "00E01E": "Cisco Systems", "00E034": "Cisco Systems", "00E04F": "Cisco Systems", "00E08F": "Cisco Systems", "00E0A3": "Cisco Systems", "00E0B0": "Cisco Systems", "00E0F7": "Cisco Systems", "00E0FE": "Cisco Systems",
  "000B86": "Aruba Networks", "001A1E": "Aruba Networks", "24DEC6": "Aruba Networks", "6CF37F": "Aruba Networks", "94B40F": "Aruba Networks", "D8C7C8": "Aruba Networks",
  "0009B0": "Onkyo", "0018E7": "Cameo", "001E58": "D-Link", "002191": "D-Link", "0026F1": "D-Link", "1CBDB9": "D-Link", "3C1E04": "D-Link", "5CD998": "D-Link", "78321B": "D-Link", "84C9B2": "D-Link", "A0AB1B": "D-Link", "B8A386": "D-Link", "C8BE19": "D-Link", "CCB255": "D-Link", "E46F13": "D-Link", "F07D68": "D-Link", "FC7516": "D-Link",
  "0018A4": "ASUSTek", "001E8C": "ASUSTek", "002354": "ASUSTek", "00248C": "ASUSTek", "002618": "ASUSTek", "1C872C": "ASUSTek", "2C56DC": "ASUSTek", "305A3A": "ASUSTek", "38D547": "ASUSTek", "40167E": "ASUSTek", "50465D": "ASUSTek", "5404A6": "ASUSTek", "704D7B": "ASUSTek", "74D02B": "ASUSTek", "88D7F6": "ASUSTek", "9C5C8E": "ASUSTek", "AC220B": "ASUSTek", "B06EBF": "ASUSTek", "BCAEC5": "ASUSTek", "D017C2": "ASUSTek", "D850E6": "ASUSTek", "E03F49": "ASUSTek", "F46D04": "ASUSTek", "F832E4": "ASUSTek",
  "00095B": "Netgear", "001B2F": "Netgear", "001E2A": "Netgear", "001F33": "Netgear", "00223F": "Netgear", "0024B2": "Netgear", "0026F2": "Netgear", "04A151": "Netgear", "08BD43": "Netgear", "100D7F": "Netgear", "20E52A": "Netgear", "28C68E": "Netgear", "2C3033": "Netgear", "30469A": "Netgear", "3894ED": "Netgear", "3C3786": "Netgear", "405D82": "Netgear", "4494FC": "Netgear", "4C60DE": "Netgear", "506A03": "Netgear", "6CB0CE": "Netgear", "744401": "Netgear", "841B5E": "Netgear", "9C3DCF": "Netgear", "A00460": "Netgear", "A42B8C": "Netgear", "B03956": "Netgear", "B07FB9": "Netgear", "C03F0E": "Netgear", "C40415": "Netgear", "C43DC7": "Netgear", "CC40D0": "Netgear", "E0469A": "Netgear", "E091F5": "Netgear", "E4F4C6": "Netgear", "F87394": "Netgear",
  "001374": "Atheros", "0019D2": "Intel", "001E64": "Intel", "0021D7": "Intel", "0022FB": "Intel", "0024D7": "Intel", "0026C7": "Intel", "080086": "Intel", "182D98": "Intel", "3C2C30": "Intel", "4466FC": "Intel", "484D7E": "Intel", "5CE0C5": "Intel", "7CB27D": "Intel", "8C1645": "Intel", "989C57": "Intel", "A44CC8": "Intel", "B49691": "Intel", "C8F750": "Intel", "D8FC93": "Intel", "E4A7A0": "Intel", "E82AEA": "Intel", "F8E4E3": "Intel",
};

function normalizeMac(raw) {
  const hex = String(raw || "").replace(/[^0-9a-f]/gi, "").toUpperCase();
  if (hex.length < 12) throw new Error("MAC address must contain 12 hex digits");
  const h = hex.slice(0, 12);
  return { hex: h, formatted: h.match(/.{1,2}/g).join(":"), oui: h.slice(0, 6), nic: h.slice(6) };
}

defineTool({
  id: "mac_lookup",
  label: "MAC address vendor & type lookup",
  group: "intel",
  brief: "Resolve a MAC address to its vendor (local OUI table + macvendors.com) and flag locally-administered, multicast, VM and randomised addresses.",
  description:
    "Look up the hardware vendor for a MAC address (12 hex digits, any separator). Normalizes to AA:BB:CC:DD:EE:FF, checks a built-in OUI table of common vendors (VMware, VirtualBox, Hyper-V, QEMU/Xen, Raspberry Pi, Apple, Cisco, MikroTik, Ubiquiti/Aruba, Netgear, D-Link, ASUS, Intel, Google, Microsoft, Parallels), then falls back to the macvendors.com API (rate limited). Also decodes address bits: unicast/multicast, globally unique vs locally administered (randomized/privacy MAC, VMs like VirtualBox 0A:00:27 and QEMU 52:54:00), and returns a likely device type hint. Note that VM MACs and randomised Wi-Fi MACs cannot be traced to a physical vendor reliably.",
  parameters: {
    type: "object",
    properties: {
      mac: { type: "string", description: "MAC address (e.g. 00:1A:2B:3C:4D:5E, 00-1a-2b-3c-4d-5e, 001a.2b3c.4d5e)" },
    },
    required: ["mac"],
  },
  timeoutMs: 20000,
  async execute(args) {
    const m = normalizeMac(args.mac);
    const first = parseInt(m.hex.slice(0, 2), 16);
    const multicast = (first & 1) === 1;
    const locallyAdministered = (first & 2) === 2;
    const lookupKey = m.oui.toUpperCase();
    let vendor = LOCAL_OUI[lookupKey] || null;
    let vendorSource = vendor ? "local OUI table" : null;
    if (!vendor) {
      try {
        const r = await fetchText(`https://api.macvendors.com/${encodeURIComponent(m.formatted)}`, { timeoutMs: 8000, headers: { Accept: "text/plain" } });
        if (r.ok && r.text && !/not found|rate limit|too many|exceeded/i.test(r.text)) { vendor = r.text.trim(); vendorSource = "api.macvendors.com"; }
        else if (r.status === 404 || /not found/i.test(r.text || "")) vendorSource = "macvendors.com: not found";
        else if (r.status === 429 || /rate|exceeded/i.test(r.text || "")) vendorSource = "macvendors.com: rate limited";
        else vendorSource = `macvendors.com: HTTP ${r.status}`;
      } catch (e) {
        vendorSource = `macvendors.com: ${errMessage(e)}`;
      }
    }
    const notes = [];
    if (multicast) notes.push("Multicast/broadcast bit set — not a unicast interface address");
    if (locallyAdministered) notes.push("Locally administered bit set — randomised/privacy MAC, VM, or manually assigned address");
    if (["080027", "0A0027"].includes(lookupKey)) notes.push("VirtualBox default VM range");
    if (["000C29", "000569", "001C14", "005056"].includes(lookupKey)) notes.push("VMware VM range");
    if (["005056"].includes(lookupKey)) notes.push("VMware host-generated range (often randomized per VM)");
    if (["525400"].includes(lookupKey)) notes.push("QEMU/KVM default range");
    if (["00155D"].includes(lookupKey)) notes.push("Microsoft Hyper-V virtual adapter");
    if (["00163E"].includes(lookupKey)) notes.push("Xen virtualized NIC");
    if (lookupKey === "DCA632" || lookupKey === "B827EB" || lookupKey === "E45F01") notes.push("Raspberry Pi Foundation OUI — single-board computer / IoT device");
    return {
      input: args.mac,
      normalized: m.formatted,
      oui: m.oui,
      nic_specific: m.nic,
      vendor: vendor || "unknown",
      vendor_source: vendorSource,
      bits: { multicast, locally_administered: locallyAdministered, universally_administered: !locallyAdministered },
      notes,
    };
  },
});

/* ------------------------------- wallet_osint ----------------------------- */

function detectChain(addr, chainArg) {
  const c = String(chainArg || "").toLowerCase();
  if (c === "btc" || c === "bitcoin") return "btc";
  if (c === "eth" || c === "ethereum") return "eth";
  const a = String(addr || "").trim();
  if (/^0x[0-9a-fA-F]{40}$/.test(a)) return "eth";
  if (/^(bc1[a-zA-HJ-NP-Z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(a)) return "btc";
  return null;
}

async function btcIntel(addr, signal) {
  const base = "https://mempool.space/api";
  const out = { chain: "bitcoin", address: addr };
  const a = await fetchJson(`${base}/address/${addr}`, { timeoutMs: 15000, headers: { Accept: "application/json" }, signal });
  if (!a.ok) throw new Error(`mempool.space returned HTTP ${a.status}${a.status === 400 ? " (invalid Bitcoin address?)" : ""}`);
  const cs = a.data?.chain_stats || {};
  const ms = a.data?.mempool_stats || {};
  const btc = (sats) => Math.round((Number(sats) || 0)) / 1e8;
  out.confirmed = { funded_txo_count: cs.funded_txo_count, funded_txo_sum_btc: btc(cs.funded_txo_sum), spent_txo_count: cs.spent_txo_count, spent_txo_sum_btc: btc(cs.spent_txo_sum), tx_count: cs.tx_count, balance_btc: btc((cs.funded_txo_sum || 0) - (cs.spent_txo_sum || 0)) };
  out.mempool = { funded_txo_count: ms.funded_txo_count, funded_txo_sum_btc: btc(ms.funded_txo_sum), spent_txo_count: ms.spent_txo_count, spent_txo_sum_btc: btc(ms.spent_txo_sum), tx_count: ms.tx_count, unconfirmed_balance_btc: btc((ms.funded_txo_sum || 0) - (ms.spent_txo_sum || 0)) };
  if (a.data?.address) out.address_format = a.data.address;
  try {
    const txs = await fetchJson(`${base}/address/${addr}/txs`, { timeoutMs: 15000, headers: { Accept: "application/json" }, signal });
    if (txs.ok && Array.isArray(txs.data)) {
      out.recent_txs = txs.data.slice(0, 10).map((t) => {
        const isInput = (t.vin || []).some((v) => v.prevout?.scriptpubkey_address === addr);
        const isOutput = (t.vout || []).some((o) => o.scriptpubkey_address === addr);
        const valueIn = (t.vin || []).reduce((s, v) => s + (v.prevout?.value || 0), 0);
        const valueOut = (t.vout || []).reduce((s, o) => s + (o.value || 0), 0);
        return {
          txid: t.txid, confirmed: t.status?.confirmed === true, block_height: t.status?.block_height, block_time: t.status?.block_time ? new Date(t.status.block_time * 1000).toISOString() : undefined,
          fee_btc: btc(t.fee), value_in_btc: btc(valueIn), value_out_btc: btc(valueOut), direction: isInput && isOutput ? "self/internal" : isInput ? "outgoing" : isOutput ? "incoming" : "unrelated",
          counterparties: Array.from(new Set([...(t.vin || []).map((v) => v.prevout?.scriptpubkey_address).filter((x) => x && x !== addr), ...(t.vout || []).map((o) => o.scriptpubkey_address).filter((x) => x && x !== addr)])).slice(0, 8),
        };
      });
    }
  } catch { /* noop */ }
  out.explorer = `https://mempool.space/address/${addr}`;
  return out;
}

async function ethIntel(addr, signal) {
  const out = { chain: "ethereum", address: addr };
  let got = false;
  try {
    const r = await fetchJson(`https://eth.blockscout.com/api/v2/addresses/${addr}`, { timeoutMs: 15000, headers: { Accept: "application/json" }, signal });
    if (r.ok && r.data) {
      const d = r.data;
      got = true;
      const wei = BigInt(d.coin_balance || "0");
      out.blockscout = {
        balance_eth: Number(wei) / 1e18, balance_wei: wei.toString(), is_contract: d.is_contract === true, is_verified: d.is_verified === true,
        name: d.name || undefined, ens_domain_name: d.ens_domain_name || undefined, implementations: (d.implementations || []).map((i) => ({ name: i.name, address: i.address_hash })),
        tx_count: d.transactions_count ?? d.tx_count, token_transfers_count: d.token_transfers_count, gas_usage_count: d.gas_usage_count, creator_address: d.creator_address_hash, creation_tx: d.creation_tx_hash, creation_time: d.creation_time,
      };
    }
  } catch { /* fallback */ }
  if (!got || out.blockscout?.balance_eth == null) {
    try {
      const b = await fetchJson(`https://api.blockcypher.com/v1/eth/main/addrs/${addr}/balance`, { timeoutMs: 15000, headers: { Accept: "application/json" }, signal });
      if (b.ok && b.data && typeof b.data.final_balance === "number") {
        out.blockcypher = { balance_eth: b.data.final_balance / 1e18, total_received_eth: b.data.total_received / 1e18, total_sent_eth: b.data.total_sent / 1e18, tx_count: b.data.n_tx };
        got = true;
      }
    } catch { /* noop */ }
  }
  if (!got) throw new Error("Ethereum lookup failed on both eth.blockscout.com and api.blockcypher.com (address invalid or APIs unavailable)");
  try {
    const t = await fetchJson(`https://eth.blockscout.com/api/v2/addresses/${addr}/transactions?filter=to%20%7C%20from`, { timeoutMs: 15000, headers: { Accept: "application/json" }, signal });
    if (t.ok && Array.isArray(t.data?.items)) {
      out.recent_txs = t.data.items.slice(0, 10).map((tx) => ({
        hash: tx.hash, from: tx.from?.hash, to: tx.to?.hash, value_eth: tx.value != null ? Number(BigInt(tx.value)) / 1e18 : undefined, fee_eth: tx.fee?.value != null ? Number(BigInt(tx.fee.value)) / 1e18 : undefined,
        status: tx.status, method: tx.method, block_number: tx.block_number, timestamp: tx.timestamp, direction: tx.from?.hash?.toLowerCase() === addr.toLowerCase() ? "outgoing" : tx.to?.hash?.toLowerCase() === addr.toLowerCase() ? "incoming" : undefined,
      }));
    }
  } catch { /* noop */ }
  out.explorer = `https://eth.blockscout.com/address/${addr}`;
  return out;
}

defineTool({
  id: "wallet_osint",
  label: "Crypto wallet OSINT (BTC/ETH)",
  group: "intel",
  brief: "Look up Bitcoin or Ethereum addresses: balances, tx counts, recent counterparties, contract/ENS/creator info via mempool.space and Blockscout/BlockCypher.",
  description:
    "Blockchain OSINT for public wallet addresses. Auto-detects BTC (legacy 1/3, bech32 bc1) vs ETH (0x + 40 hex) or accepts chain=btc|eth. Bitcoin: queries mempool.space /address and /txs for confirmed and mempool funded/spent sums, balance, tx count and the 10 most recent transactions with direction and counterparty addresses. Ethereum: queries eth.blockscout.com for native balance, contract status, verification, ENS name, contract implementations, creator address/creation tx, tx counts, and recent transactions (from/to/value/method/status); falls back to BlockCypher if Blockscout fails. Returns balance in native units (BTC/ETH), totals, recent transaction sample, counterparties to pivot into further investigation, and explorer links.",
  parameters: {
    type: "object",
    properties: {
      address: { type: "string", description: "Bitcoin or Ethereum address" },
      chain: { type: "string", enum: ["auto", "btc", "eth"], description: "Chain (default auto-detect)" },
    },
    required: ["address"],
  },
  timeoutMs: 45000,
  async execute(args) {
    const addr = String(args.address || "").trim();
    if (!addr) throw new Error("address is required");
    const chain = detectChain(addr, args.chain === "auto" ? "" : args.chain);
    if (!chain) throw new Error("address is not a valid BTC or ETH address (use 0x... 40 hex for ETH, 1/3/bc1... for BTC)");
    return chain === "btc" ? btcIntel(addr) : ethIntel(addr);
  },
});
