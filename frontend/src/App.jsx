/*
 * ╔══════════════════════════════════════════════════════════════════════════════╗
 * ║  EV Loader — Security Monitoring Platform                                  ║
 * ║  Frontend · React / Material UI                                            ║
 * ╠══════════════════════════════════════════════════════════════════════════════╣
 * ║  Author  : Panagiotis Nikologiannis                                        ║
 * ║  Team    : Cybersecurity · Parity Platform P.C.                            ║
 * ║  Purpose : Single-page dashboard that lets operators add domains, trigger  ║
 * ║            a backend scan, and visualise SSL/TLS health, security headers, ║
 * ║            DNSSEC/CAA status, and per-domain security scores in real time. ║
 * ╚══════════════════════════════════════════════════════════════════════════════╝
 */

import { useState, useEffect, useCallback, useMemo } from "react"
import {
  Box, Container, Typography, TextField, Button, Chip,
  Table, TableBody, TableCell, TableContainer, TableHead,
  TableRow, Paper, Tabs, Tab, Dialog, DialogContent,
  DialogTitle, IconButton, LinearProgress, Fade,
  FormControlLabel, Switch, Snackbar, Alert, Tooltip,
} from "@mui/material"
import { createTheme, ThemeProvider } from "@mui/material/styles"
import { keyframes } from "@emotion/react"
import CloseIcon from "@mui/icons-material/Close"
import AddIcon from "@mui/icons-material/Add"
import SearchIcon from "@mui/icons-material/Search"
import RefreshIcon from "@mui/icons-material/Refresh"
import BugReportIcon from "@mui/icons-material/BugReport"

// ── Color design tokens ───────────────────────────────────────────────────────
// Centralised palette: every color used in the UI lives here so restyling
// only requires editing this one object.
const C = {
  bg:      "#07070c",   // page background
  surf:    "#0d0d16",   // header / elevated surface
  surf2:   "#121220",   // card / dialog background
  surf3:   "#17172a",   // table header / inset surface
  border:  "#1c1c2c",   // subtle separator
  border2: "#282840",   // slightly more visible border
  amber:   "#d4a020",   // primary brand accent
  amberHi: "#e6b430",   // amber on hover
  red:     "#ff3447",   // danger / expired
  redBg:   "#1e0407",   // danger card background
  green:   "#00d48a",   // safe / active
  greenBg: "#001c0e",   // safe card background
  text:    "#f0f0f8",   // primary text
  text2:   "#9898bc",   // secondary / muted text
  text3:   "#55556e",   // placeholder / disabled text
}

// RFC-compliant regex used to validate domain input before it is added to
// the scan queue. Rejects bare IPs, localhost, and malformed strings.
const DOMAIN_REGEX = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/

// ── CSS keyframe animations ───────────────────────────────────────────────────

// Animated ellipsis used in the "SCANNING..." loading label.
const dotsAnim = keyframes`
  0%   { content: "."; }
  33%  { content: ".."; }
  66%  { content: "..."; }
  100% { content: "."; }
`
// Horizontal beam that sweeps across the loading bar.
const scanBeam = keyframes`
  0%   { left: -40%; opacity: 0; }
  5%   { opacity: 1; }
  95%  { opacity: 1; }
  100% { left: 140%; opacity: 0; }
`
// Subtle slide-up entrance used for the empty state panel.
const fadeUp = keyframes`
  from { opacity: 0; transform: translateY(10px); }
  to   { opacity: 1; transform: translateY(0); }
`
// Pulsing dot that conveys "live" system health status.
const blinkDot = keyframes`
  0%, 100% { opacity: 1; }
  50%       { opacity: 0.2; }
`

// ── MUI theme override ────────────────────────────────────────────────────────
// Dark mode with the amber accent, custom typography, and global overrides
// that strip the default paper gradient and button shadows for a flat look.
const theme = createTheme({
  palette: {
    mode: "dark",
    primary:    { main: C.amber },
    background: { default: C.bg, paper: C.surf2 },
    error:      { main: C.red },
    success:    { main: C.green },
  },
  typography: { fontFamily: '"Rajdhani", sans-serif' },
  shape: { borderRadius: 2 },
  components: {
    MuiPaper:  { styleOverrides: { root: { backgroundImage: "none" } } },
    MuiDialog: { styleOverrides: { paper: { backgroundImage: "none" } } },
    MuiButton: {
      styleOverrides: {
        root: {
          fontFamily: '"Rajdhani", sans-serif',
          fontWeight: 700,
          letterSpacing: "0.12em",
          borderRadius: 2,
          boxShadow: "none",
          "&:hover": { boxShadow: "none" },
        },
      },
    },
    MuiTab: {
      styleOverrides: {
        root: { fontFamily: '"Rajdhani", sans-serif', fontWeight: 700, letterSpacing: "0.1em" },
      },
    },
  },
})

// ── Shared style shortcuts ────────────────────────────────────────────────────
// Inline sx snippets reused across multiple components.

const MONO = { fontFamily: '"JetBrains Mono", monospace' } // data / code values
const RAJA = { fontFamily: '"Rajdhani", sans-serif' }      // labels / headings

// Standard table-header cell style applied to all column headings.
const thSx = {
  ...RAJA, color: C.amber, fontWeight: 700,
  fontSize: "0.75em", letterSpacing: "0.15em", textTransform: "uppercase",
  borderBottom: `1px solid ${C.border2}`,
  bgcolor: C.surf3, py: 1.5, px: 2,
}

// Applied to every table that renders HTML injected by the backend, ensuring
// consistent row styling regardless of which tab is active.
const injectedTableSx = {
  "& tbody tr td": {
    ...MONO,
    color: C.text2,
    fontSize: "0.82em",
    borderBottom: `1px solid ${C.border}`,
    padding: "10px 16px",
  },
  "& tbody tr:last-child td": { borderBottom: "none" },
  "& tbody tr:hover td": { color: C.text },
}

// ── Reusable UI sub-components ────────────────────────────────────────────────

// Decorative hexagonal logo mark rendered as inline SVG.
const HexMark = () => (
  <svg width="34" height="38" viewBox="0 0 34 38" fill="none" aria-hidden="true" style={{ flexShrink: 0 }}>
    <path d="M17 2L32 10.5V27.5L17 36L2 27.5V10.5L17 2Z"
          stroke={C.amber} strokeWidth="1.5" fill="none" />
    <path d="M17 10L26 15.2V25.8L17 31L8 25.8V15.2L17 10Z"
          fill={C.amber} fillOpacity="0.12" stroke={C.amber} strokeWidth="1" strokeOpacity="0.5" />
    <circle cx="17" cy="20.5" r="3.5" fill={C.amber} fillOpacity="0.9" />
  </svg>
)

// Four corner bracket lines rendered as absolutely-positioned Box elements.
// Used to give stat cards and panels a "targeting reticle" aesthetic.
const CornerBrackets = ({ color = C.amber, size = 13 }) => (
  <>
    {[
      { top: 0,    left: 0,  borderTop:    `1.5px solid ${color}`, borderLeft:  `1.5px solid ${color}` },
      { top: 0,    right: 0, borderTop:    `1.5px solid ${color}`, borderRight: `1.5px solid ${color}` },
      { bottom: 0, left: 0,  borderBottom: `1.5px solid ${color}`, borderLeft:  `1.5px solid ${color}` },
      { bottom: 0, right: 0, borderBottom: `1.5px solid ${color}`, borderRight: `1.5px solid ${color}` },
    ].map((pos, i) => (
      <Box key={i} sx={{ position: "absolute", width: size, height: size, pointerEvents: "none", ...pos }} />
    ))}
  </>
)

// ── Root application component ────────────────────────────────────────────────
export default function App() {

  // Queued domain names that will be sent to the backend on the next scan.
  const [domainsList,      setDomainsList]      = useState([])
  // Controlled value of the domain text field.
  const [inputValue,       setInputValue]       = useState("")
  // True while the /scan fetch is in flight.
  const [loading,          setLoading]          = useState(false)
  // Controls which result tab (SSL Monitor / Security Controller) is shown.
  const [activeTab,        setActiveTab]        = useState(0)
  // Whether the results dashboard is visible (hidden before first scan).
  const [dashboardVisible, setDashboardVisible] = useState(false)
  // Controls the per-domain deep-dive modal (triggered by table row clicks).
  const [modalOpen,        setModalOpen]        = useState(false)
  const [modalData,        setModalData]        = useState(null)
  // Controls the three list-detail modals (expired, expiring, secure).
  const [redModalOpen,     setRedModalOpen]     = useState(false)
  const [orangeModalOpen,  setOrangeModalOpen]  = useState(false)
  const [greenModalOpen,   setGreenModalOpen]   = useState(false)
  // Network / validation error messages.
  const [error,            setError]            = useState(null)
  const [inputError,       setInputError]       = useState(null)
  // When true the scan skips subdomain discovery and only checks entered domains.
  const [quickScan,        setQuickScan]        = useState(false)

  // ── API Pen Test scanner state ──────────────────────────────────────────────
  const [pentestOpen,        setPentestOpen]        = useState(false)
  const [pentestTarget,      setPentestTarget]      = useState("")
  const [pentestTargetError, setPentestTargetError] = useState(null)
  const [pentestLoading,     setPentestLoading]     = useState(false)
  const [pentestResults,     setPentestResults]     = useState(null)
  // True when the dialog was opened by clicking a row button (target pre-filled).
  const [pentestPreFilled,   setPentestPreFilled]   = useState(false)

  // All result fields from the /scan API response, initialised to safe defaults
  // so the dashboard renders without crashing before the first scan completes.
  const [data, setData] = useState({
    expired_count: 0, expiring_count: 0, active_count: 0,
    dnssec_count: 0, caa_count: 0, chain_trusted_count: 0,
    success_rate: 0,
    ssl_table_html: "", security_table_html: "", dns_table_html: "",
    expired_list_html: "", expiring_list_html: "", active_list_html: "",
    found_domains: [],
  })

  // ── Domain management ───────────────────────────────────────────────────────

  const addDomain = () => {
    const d = inputValue.trim()
    if (!d) return
    // Validate format before adding to avoid confusing backend errors later.
    if (!DOMAIN_REGEX.test(d)) { setInputError("Enter a valid domain (e.g. evloader.com)"); return }
    // Prevent duplicates silently messing up result counts.
    if (domainsList.includes(d)) { setInputError(`${d} is already in the list`); return }
    setInputError(null)
    setDomainsList([...domainsList, d])
    setInputValue("")
  }

  const removeDomain = d => { setDomainsList(domainsList.filter(x => x !== d)); setDashboardVisible(false) }
  const clearAll     = () => { setDomainsList([]); setDashboardVisible(false); setError(null); setInputError(null) }

  // Replaces all data state at once and reveals the dashboard.
  const updateData = result => { setData(result); setDashboardVisible(true); setLoading(false) }

  // ── Scan trigger ────────────────────────────────────────────────────────────

  const scanDomains = async () => {
    if (domainsList.length === 0) return
    setLoading(true); setError(null); setDashboardVisible(false)
    try {
      // skip_discovery=true activates Quick Scan mode on the backend (no subdomain enumeration).
      const res = await fetch(`http://localhost:8000/scan?domains=${domainsList.join(",")}&skip_discovery=${quickScan}`)
      if (!res.ok) throw new Error(`Server error: ${res.status} ${res.statusText}`)
      updateData(await res.json())
    } catch (err) { setError(err.message); setLoading(false) }
  }

  // ── API Pen Test trigger ─────────────────────────────────────────────────────
  // Sends a POST to /api-pentest with the target URL entered in the dialog.
  // Probes the OWASP-derived wordlist without authorization headers; any HTTP
  // 200 response is a critical finding returned to the results state.

  const runPentest = async () => {
    const url = pentestTarget.trim()
    if (!url) { setPentestTargetError("Enter a target URL"); return }
    if (!/^https?:\/\/.+/.test(url)) { setPentestTargetError("URL must start with http:// or https://"); return }
    setPentestTargetError(null)
    setPentestLoading(true)
    setPentestResults(null)
    try {
      const res = await fetch("http://localhost:8000/api-pentest", {
        method:  "POST",
        headers: { "Content-Type": "application/json" },
        body:    JSON.stringify({ target_url: url }),
      })
      const json = await res.json()
      if (!res.ok) throw new Error(json.error || `Server error: ${res.status}`)
      setPentestResults(json)
    } catch (err) {
      setPentestTargetError(err.message)
    } finally {
      setPentestLoading(false)
    }
  }

  // ── Modal bridge ────────────────────────────────────────────────────────────
  // The backend injects raw HTML into table bodies including onclick attributes
  // that call window.openSecurityModal(). This function is the React handler
  // that those injected onclick calls land on.
  const openSecurityModal = useCallback((
    domain, expiry, tls, hsts, csp, x_frame, x_content,
    ports, score, chain, chain_depth, dnssec, caa, caa_records
  ) => {
    setModalData({ domain, expiry, tls, hsts, csp, x_frame, x_content, ports, score, chain, chain_depth, dnssec, caa, caa_records })
    setModalOpen(true)
  }, [])

  // Attach the callback to window so backend-injected onclick attributes can reach it.
  // Cleaned up when the component unmounts to avoid stale references.
  useEffect(() => {
    window.openSecurityModal = openSecurityModal
    return () => { delete window.openSecurityModal }
  }, [openSecurityModal])

  // Bridge for the per-row PEN TEST buttons injected by the backend into the
  // Security Controller table. Receives the bare domain, pre-fills the target
  // URL, and opens the dialog in "pre-filled" mode (no URL input needed).
  const openPentestForDomain = useCallback((domain) => {
    setPentestTarget(`https://${domain}`)
    setPentestPreFilled(true)
    setPentestResults(null)
    setPentestTargetError(null)
    setPentestOpen(true)
  }, [])

  useEffect(() => {
    window.openPentestForDomain = openPentestForDomain
    return () => { delete window.openPentestForDomain }
  }, [openPentestForDomain])

  // ── Helpers ─────────────────────────────────────────────────────────────────

  // Returns a traffic-light color based on the numeric security score.
  const scoreColor = s => s < 50 ? C.red : s < 85 ? C.amber : C.green

  // Memoised config for the three list-detail modals so the array reference
  // only changes when the relevant open-state or data actually changes.
  const listModals = useMemo(() => [
    { open: redModalOpen,    setOpen: setRedModalOpen,    title: "EXPIRED / ERROR", color: C.red,   html: data.expired_list_html },
    { open: orangeModalOpen, setOpen: setOrangeModalOpen, title: "EXPIRING SOON",   color: C.amber, html: data.expiring_list_html },
    { open: greenModalOpen,  setOpen: setGreenModalOpen,  title: "SECURE DOMAINS",  color: C.green, html: data.active_list_html },
  ], [redModalOpen, orangeModalOpen, greenModalOpen, data])

  // ── Render ──────────────────────────────────────────────────────────────────
  return (
    <ThemeProvider theme={theme}>
      {/* Full-page container with a subtle grid background */}
      <Box sx={{
        bgcolor: C.bg, minHeight: "100vh",
        backgroundImage: `
          linear-gradient(${C.text3}18 1px, transparent 1px),
          linear-gradient(90deg, ${C.text3}18 1px, transparent 1px)
        `,
        backgroundSize: "36px 36px",
      }}>

        {/* ── Sticky header ──────────────────────────────────────────────── */}
        {/* Contains the logo, domain input, ADD / SCAN buttons, Quick Scan
            toggle, and chips for each queued domain. */}
        <Box component="header" sx={{
          bgcolor: `${C.surf}f0`,
          backdropFilter: "blur(10px)",
          position: "sticky", top: 0, zIndex: 100,
          borderBottom: `1px solid ${C.border}`,
        }}>
          <Box sx={{ px: { xs: 2, md: 4 }, py: 2 }}>

            {/* Top row: logo | divider | input controls */}
            <Box sx={{ display: "flex", alignItems: "flex-start", justifyContent: "center", gap: 2, flexWrap: "wrap" }}>

              {/* Brand logo */}
              <Box sx={{ display: "flex", alignItems: "center", gap: 1.5, flexShrink: 0, mr: { xs: 0, md: 1.5 } }}>
                <HexMark />
                <Box>
                  <Typography sx={{ ...RAJA, color: C.amber, fontWeight: 700, fontSize: "1.2em", letterSpacing: "0.25em", lineHeight: 1.05 }}>
                    EV LOADER
                  </Typography>
                  <Typography sx={{ ...RAJA, color: C.text3, fontSize: "0.6em", letterSpacing: "0.2em", lineHeight: 1.1 }}>
                    SECURITY MONITORING SYSTEM
                  </Typography>
                </Box>
              </Box>

              {/* Vertical divider between logo and controls */}
              <Box sx={{ width: "1px", height: 38, bgcolor: C.border, alignSelf: "center", flexShrink: 0, display: { xs: "none", md: "block" } }} />

              {/* Domain text field + ADD + SCAN + queued-count chip */}
              <Box sx={{ display: "flex", gap: 1, alignItems: "flex-start", flexWrap: "wrap" }}>
                <TextField
                  value={inputValue}
                  onChange={e => { setInputValue(e.target.value); setInputError(null) }}
                  onKeyDown={e => e.key === "Enter" && addDomain()}   // Enter key shortcut
                  placeholder="domain.com"
                  size="small"
                  error={Boolean(inputError)}
                  helperText={inputError || " "}   // always reserves space to prevent layout shift
                  slotProps={{
                    htmlInput: { "aria-label": "Domain name input" },
                    formHelperText: { "aria-live": "polite" },
                  }}
                  sx={{
                    width: 230,
                    "& .MuiOutlinedInput-root": {
                      ...MONO, color: C.text, fontSize: "0.85em",
                      "& fieldset":             { borderColor: inputError ? C.red : C.border2, borderWidth: 1 },
                      "&:hover fieldset":       { borderColor: inputError ? C.red : C.amber },
                      "&.Mui-focused fieldset": { borderColor: inputError ? C.red : C.amber },
                    },
                    "& input::placeholder":      { color: C.text3, opacity: 1 },
                    "& .MuiFormHelperText-root": { ...MONO, color: C.red, mt: 0.4, fontSize: "0.68em", letterSpacing: 0 },
                  }}
                />
                <Button variant="contained" onClick={addDomain} startIcon={<AddIcon />}
                  aria-label="Add domain to scan list"
                  sx={{ bgcolor: C.amber, color: "#000", mt: "2px", fontSize: "0.78em", "&:hover": { bgcolor: C.amberHi } }}>
                  ADD
                </Button>
                <Button variant="outlined" onClick={scanDomains} startIcon={<SearchIcon />}
                  disabled={domainsList.length === 0}
                  sx={{ borderColor: C.amber, color: C.amber, mt: "2px", fontSize: "0.78em",
                    "&:hover": { borderColor: C.amberHi, bgcolor: `${C.amber}12` },
                    "&.Mui-disabled": { borderColor: C.border2, color: C.text3 } }}>
                  SCAN
                </Button>
                <Tooltip title="Probe a target API for unprotected endpoints (OWASP API2: Broken Authentication). Authorized use only." placement="bottom" arrow>
                  <Button variant="outlined"
                    startIcon={<BugReportIcon />}
                    onClick={() => { setPentestOpen(true); setPentestResults(null); setPentestTarget(""); setPentestTargetError(null); setPentestPreFilled(false) }}
                    sx={{ borderColor: C.red, color: C.red, mt: "2px", fontSize: "0.78em",
                      "&:hover": { borderColor: C.red, bgcolor: `${C.red}12` } }}>
                    PEN TEST
                  </Button>
                </Tooltip>
                {domainsList.length > 0 && (
                  <Chip label={`${domainsList.length} queued`} size="small"
                    sx={{ ...MONO, bgcolor: `${C.amber}12`, color: C.amber,
                      border: `1px solid ${C.amber}35`, fontSize: "0.68em", mt: "6px", height: 24 }} />
                )}
              </Box>
            </Box>

            {/* Second row: Quick Scan toggle + per-domain chips + Clear All */}
            <Box sx={{ mt: 1.5, display: "flex", alignItems: "center", justifyContent: "center", gap: 1, flexWrap: "wrap" }}>
              <Tooltip title="Quick Scan skips subdomain discovery and scans only the domains you entered." placement="bottom" arrow>
                <FormControlLabel
                  control={
                    <Switch checked={quickScan} onChange={e => setQuickScan(e.target.checked)} size="small"
                      sx={{
                        "& .MuiSwitch-switchBase.Mui-checked": { color: C.amber },
                        "& .MuiSwitch-switchBase.Mui-checked + .MuiSwitch-track": { bgcolor: C.amber },
                        "& .MuiSwitch-track": { bgcolor: C.border2 },
                      }} />
                  }
                  label={
                    <Typography sx={{ ...RAJA, color: quickScan ? C.amber : C.text3, fontSize: "0.7em", letterSpacing: "0.18em" }}>
                      QUICK SCAN
                    </Typography>
                  }
                  sx={{ mr: 0 }}
                />
              </Tooltip>

              {/* One chip per queued domain; clicking the × removes it */}
              {domainsList.map(d => (
                <Chip key={d} label={d} onDelete={() => removeDomain(d)}
                  sx={{ ...MONO, bgcolor: C.surf3, color: C.text2,
                    border: `1px solid ${C.border2}`, fontSize: "0.7em", height: 24,
                    "&:hover": { borderColor: C.amber },
                    "& .MuiChip-deleteIcon": { color: `${C.red}88`, fontSize: "0.9em", "&:hover": { color: C.red } },
                  }} />
              ))}

              {/* Show "CLEAR ALL" only when there is more than one domain queued */}
              {domainsList.length > 1 && (
                <Button size="small" onClick={clearAll}
                  sx={{ ...RAJA, color: C.text3, fontSize: "0.65em", letterSpacing: "0.1em",
                    textTransform: "none", minWidth: "auto", px: 1,
                    "&:hover": { color: C.red, bgcolor: "transparent" } }}>
                  CLEAR ALL
                </Button>
              )}
            </Box>
          </Box>

          {/* Decorative amber gradient rule at the bottom of the header */}
          <Box sx={{ height: "1px", background: `linear-gradient(90deg, transparent 0%, ${C.amber}65 25%, ${C.amber}65 75%, transparent 100%)` }} />
        </Box>

        {/* ── Empty state ─────────────────────────────────────────────────── */}
        {/* Shown before the first scan completes. Includes a CTA button when
            domains have been queued but SCAN has not been pressed yet. */}
        {!loading && !dashboardVisible && (
          <Box sx={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center",
            py: 16, gap: 3, animation: `${fadeUp} 0.5s ease forwards` }}>
            <Box sx={{ position: "relative", p: 3 }}>
              <CornerBrackets color={C.border2} size={14} />
              <SearchIcon sx={{ fontSize: 46, color: C.text3, display: "block" }} />
            </Box>
            <Typography sx={{ ...RAJA, color: C.text3, fontSize: "0.82em", letterSpacing: "0.28em" }}>
              NO SCAN DATA
            </Typography>
            <Typography sx={{ ...MONO, color: `${C.text3}cc`, fontSize: "0.72em", maxWidth: 300,
              textAlign: "center", lineHeight: 1.7 }}>
              Add one or more domains and press SCAN to begin monitoring.
            </Typography>
            {domainsList.length > 0 && (
              <Button variant="outlined" onClick={scanDomains} startIcon={<SearchIcon />}
                sx={{ borderColor: C.amber, color: C.amber, ...RAJA, letterSpacing: "0.15em",
                  "&:hover": { borderColor: C.amberHi, bgcolor: `${C.amber}12` } }}>
                SCAN {domainsList.length} DOMAIN{domainsList.length !== 1 ? "S" : ""}
              </Button>
            )}
          </Box>
        )}

        {/* ── Loading state ────────────────────────────────────────────────── */}
        {/* Displayed while the /scan fetch is in progress. The animated beam
            gives the operator visual feedback that work is ongoing. */}
        {loading && (
          <Box sx={{ display: "flex", flexDirection: "column", alignItems: "center", py: 14, gap: 4 }}>
            <Box sx={{ position: "relative", width: 260, height: 3, bgcolor: C.surf3, overflow: "hidden" }}>
              <Box sx={{
                position: "absolute", top: 0, bottom: 0, width: "40%",
                background: `linear-gradient(90deg, transparent, ${C.amber}, transparent)`,
                animation: `${scanBeam} 2s ease-in-out infinite`,
              }} />
            </Box>
            <Box sx={{ textAlign: "center" }}>
              <Typography sx={{ ...RAJA, color: C.amber, letterSpacing: "0.35em", fontSize: "1.1em" }}>
                SCANNING
                {/* CSS pseudo-element cycles through "." / ".." / "..." */}
                <Box component="span" sx={{ "&::after": { content: '"."', animation: `${dotsAnim} 1.5s steps(3, end) infinite` } }} />
              </Typography>
              <Typography sx={{ ...MONO, color: C.text3, fontSize: "0.72em", mt: 0.8 }}>
                {domainsList.length} domain{domainsList.length !== 1 ? "s" : ""} in queue
              </Typography>
            </Box>
          </Box>
        )}

        {/* ── Results dashboard ────────────────────────────────────────────── */}
        {/* Fades in after a successful scan. Contains the three stat cards,
            the tab bar, and the active table view. */}
        <Fade in={dashboardVisible && !loading} timeout={400}>
          <Box>
            {dashboardVisible && !loading && (
              <>

                {/* Stat cards — clicking each card opens the corresponding list modal */}
                <Container maxWidth="lg" sx={{ py: 3 }}>
                  <Box sx={{ display: "flex", gap: 2, flexWrap: "wrap" }}>

                    {/* Expired / Error card */}
                    <Tooltip title="Click to view expired / error domains" placement="top" arrow>
                      <Box role="button" tabIndex={0}
                        aria-label={`View expired domains (${data.expired_count} total)`}
                        onClick={() => setRedModalOpen(true)}
                        onKeyDown={e => (e.key === "Enter" || e.key === " ") && setRedModalOpen(true)}
                        sx={{
                          position: "relative", flex: 1, minWidth: 190, cursor: "pointer",
                          bgcolor: C.redBg, borderRadius: 1, p: 3, textAlign: "center",
                          border: `1px solid ${C.red}30`,
                          transition: "all 0.18s ease",
                          "&:hover": { borderColor: `${C.red}70`, boxShadow: `0 0 28px ${C.red}1a`, transform: "translateY(-3px)" },
                          "&:focus-visible": { outline: `2px solid ${C.amber}`, outlineOffset: 2 },
                        }}>
                        <CornerBrackets color={C.red} size={12} />
                        <Typography sx={{ ...RAJA, color: `${C.red}a0`, fontSize: "0.7em", letterSpacing: "0.2em", mb: 1 }}>
                          EXPIRED / ERROR
                        </Typography>
                        <Typography sx={{ ...MONO, color: C.text, fontSize: "2.8em", fontWeight: 700, lineHeight: 1 }}>
                          {data.expired_count}
                        </Typography>
                      </Box>
                    </Tooltip>

                    {/* Expiring soon card (certificates within 30 days) */}
                    <Tooltip title="Click to view expiring soon domains" placement="top" arrow>
                      <Box role="button" tabIndex={0}
                        aria-label={`View expiring soon domains (${data.expiring_count} total)`}
                        onClick={() => setOrangeModalOpen(true)}
                        onKeyDown={e => (e.key === "Enter" || e.key === " ") && setOrangeModalOpen(true)}
                        sx={{
                          position: "relative", flex: 1, minWidth: 190, cursor: "pointer",
                          bgcolor: `${C.amber}08`, borderRadius: 1, p: 3, textAlign: "center",
                          border: `1px solid ${C.amber}30`,
                          transition: "all 0.18s ease",
                          "&:hover": { borderColor: `${C.amber}70`, boxShadow: `0 0 28px ${C.amber}14`, transform: "translateY(-3px)" },
                          "&:focus-visible": { outline: `2px solid ${C.amber}`, outlineOffset: 2 },
                        }}>
                        <CornerBrackets color={C.amber} size={12} />
                        <Typography sx={{ ...RAJA, color: `${C.amber}a0`, fontSize: "0.7em", letterSpacing: "0.2em", mb: 1 }}>
                          EXPIRING SOON
                        </Typography>
                        <Typography sx={{ ...MONO, color: C.text, fontSize: "2.8em", fontWeight: 700, lineHeight: 1 }}>
                          {data.expiring_count}
                        </Typography>
                      </Box>
                    </Tooltip>

                    {/* Secure card (certificates valid for > 30 days) */}
                    <Tooltip title="Click to view secure domains" placement="top" arrow>
                      <Box role="button" tabIndex={0}
                        aria-label={`View secure domains (${data.active_count} total)`}
                        onClick={() => setGreenModalOpen(true)}
                        onKeyDown={e => (e.key === "Enter" || e.key === " ") && setGreenModalOpen(true)}
                        sx={{
                          position: "relative", flex: 1, minWidth: 190, cursor: "pointer",
                          bgcolor: C.greenBg, borderRadius: 1, p: 3, textAlign: "center",
                          border: `1px solid ${C.green}30`,
                          transition: "all 0.18s ease",
                          "&:hover": { borderColor: `${C.green}70`, boxShadow: `0 0 28px ${C.green}14`, transform: "translateY(-3px)" },
                          "&:focus-visible": { outline: `2px solid ${C.amber}`, outlineOffset: 2 },
                        }}>
                        <CornerBrackets color={C.green} size={12} />
                        <Typography sx={{ ...RAJA, color: `${C.green}a0`, fontSize: "0.7em", letterSpacing: "0.2em", mb: 1 }}>
                          SECURE
                        </Typography>
                        <Typography sx={{ ...MONO, color: C.text, fontSize: "2.8em", fontWeight: 700, lineHeight: 1 }}>
                          {data.active_count}
                        </Typography>
                      </Box>
                    </Tooltip>

                  </Box>
                </Container>

                {/* Tab bar: switches between SSL Monitor and Security Controller views */}
                <Box sx={{ bgcolor: C.surf, borderTop: `1px solid ${C.border}`, borderBottom: `1px solid ${C.border}` }}>
                  <Container maxWidth="lg">
                    <Tabs value={activeTab} onChange={(e, v) => setActiveTab(v)}
                      sx={{
                        "& .MuiTab-root": { ...RAJA, color: C.text2, fontSize: "0.78em", letterSpacing: "0.15em", minHeight: 44, py: 1.5 },
                        "& .Mui-selected": { color: C.amber },
                        "& .MuiTabs-indicator": { bgcolor: C.amber, height: "2px" },
                      }}>
                      <Tab label="SSL MONITOR" />
                      <Tab label="SECURITY CONTROLLER" />
                    </Tabs>
                  </Container>
                </Box>

                <Container maxWidth="lg" sx={{ py: 3 }}>

                  {/* Tab 0 — SSL Monitor: shows cert expiry, TLS version, issuer */}
                  {activeTab === 0 && (
                    <TableContainer component={Paper} sx={{
                      bgcolor: C.surf2, border: `1px solid ${C.border}`, borderRadius: 1,
                      ...injectedTableSx,
                      "& tbody tr:hover": { bgcolor: `${C.amber}08` },
                    }}>
                      <Table>
                        <TableHead>
                          <TableRow>
                            {["Domain", "Expiry Date", "TLS Version", "Certificate Issuer"].map(h => (
                              <TableCell key={h} sx={thSx}>{h}</TableCell>
                            ))}
                          </TableRow>
                        </TableHead>
                        {/* SECURITY NOTE: Renders raw HTML from the backend including onclick handlers
                            (window.openSecurityModal). XSS risk if the API is compromised. Fix requires
                            the backend to return structured JSON rows instead of HTML strings. */}
                        <TableBody dangerouslySetInnerHTML={{ __html: data.ssl_table_html }} />
                      </Table>
                    </TableContainer>
                  )}

                  {/* Tab 1 — Security Controller: shows health score bar + security scoring table.
                      Each row is clickable and opens the per-domain deep-dive modal. */}
                  {activeTab === 1 && (
                    <>
                      {/* System health score bar — average of all per-domain scores */}
                      <Box sx={{ mb: 3, p: 2.5, bgcolor: C.surf2, border: `1px solid ${C.border}`, borderRadius: 1, position: "relative" }}>
                        <CornerBrackets color={C.border2} size={10} />
                        <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "center", mb: 1.5 }}>
                          <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
                            {/* Pulsing dot whose color reflects overall health */}
                            <Box sx={{ width: 6, height: 6, borderRadius: "50%", bgcolor: scoreColor(data.success_rate),
                              boxShadow: `0 0 6px ${scoreColor(data.success_rate)}`,
                              animation: `${blinkDot} 2.5s ease-in-out infinite` }} />
                            <Typography sx={{ ...RAJA, color: C.text2, fontSize: "0.72em", letterSpacing: "0.2em" }}>
                              SYSTEM HEALTH SCORE
                            </Typography>
                          </Box>
                          <Typography sx={{ ...MONO, color: scoreColor(data.success_rate), fontWeight: 700, fontSize: "0.82em" }}>
                            {data.success_rate}%
                          </Typography>
                        </Box>
                        <LinearProgress variant="determinate" value={data.success_rate}
                          sx={{ height: 5, borderRadius: 0, bgcolor: C.surf3,
                            "& .MuiLinearProgress-bar": { bgcolor: scoreColor(data.success_rate), transition: "transform 0.8s ease" }
                          }} />
                      </Box>

                      <TableContainer component={Paper} sx={{
                        bgcolor: C.surf2, border: `1px solid ${C.border}`, borderRadius: 1,
                        ...injectedTableSx,
                        "& tbody tr": { cursor: "pointer" },
                        "& tbody tr:hover": { bgcolor: `${C.amber}10` },
                      }}>
                        <Table>
                          <TableHead>
                            <TableRow>
                              {["Domain", "Expiry Date", "Security Score", ""].map(h => (
                                <TableCell key={h} sx={{ ...thSx, ...(h === "" && { width: 110, textAlign: "right" }) }}>{h}</TableCell>
                              ))}
                            </TableRow>
                          </TableHead>
                          {/* SECURITY NOTE: Renders raw HTML from the backend including onclick handlers
                              (window.openSecurityModal). XSS risk if the API is compromised. Fix requires
                              the backend to return structured JSON rows instead of HTML strings. */}
                          <TableBody dangerouslySetInnerHTML={{ __html: data.security_table_html }} />
                        </Table>
                      </TableContainer>
                    </>
                  )}

                  {/* RESCAN button — re-runs the full scan with the current domain queue */}
                  <Box sx={{ display: "flex", justifyContent: "center", mt: 4 }}>
                    <Button variant="outlined" onClick={scanDomains} startIcon={<RefreshIcon />}
                      disabled={domainsList.length === 0}
                      sx={{ borderColor: C.amber, color: C.amber, px: 4, py: 1.2,
                        ...RAJA, letterSpacing: "0.2em", fontSize: "0.8em",
                        "&:hover": { borderColor: C.amberHi, bgcolor: `${C.amber}12` },
                        "&.Mui-disabled": { borderColor: C.border2, color: C.text3 } }}>
                      RESCAN
                    </Button>
                  </Box>

                </Container>
              </>
            )}
          </Box>
        </Fade>

        {/* ── Per-domain deep-dive modal ───────────────────────────────────── */}
        {/* Opened by window.openSecurityModal() calls inside the injected table
            HTML. Displays all 12 security attributes for the selected domain
            plus its individual score bar. */}
        <Dialog open={modalOpen} onClose={() => setModalOpen(false)} maxWidth="sm" fullWidth
          PaperProps={{ sx: { bgcolor: C.surf2, border: `1px solid ${C.border2}`, borderRadius: 1 } }}>
          <DialogTitle sx={{ ...RAJA, color: C.amber, borderBottom: `1px solid ${C.border}`, py: 1.5, px: 3, fontSize: "0.95em", letterSpacing: "0.15em" }}>
            {modalData?.domain}
            <Box component="span" sx={{ ...RAJA, color: C.text3, ml: 1.5, fontWeight: 500, fontSize: "0.85em" }}>/ DEEP DIVE</Box>
            <IconButton aria-label="Close dialog" onClick={() => setModalOpen(false)}
              sx={{ position: "absolute", right: 8, top: 8, color: C.text2, "&:hover": { color: C.text } }}>
              <CloseIcon fontSize="small" />
            </IconButton>
          </DialogTitle>
          <DialogContent sx={{ px: 3, pt: 2, pb: 3 }}>
            {modalData && (
              <>
                {/* Attribute rows: [label, value, color] — color conveys pass/warn/fail */}
                {[
                  ["Expiry Date",     modalData.expiry,       C.amber],
                  ["TLS Version",     modalData.tls,          modalData.tls === "TLSv1.3" ? C.green : modalData.tls === "TLSv1.2" ? C.amber : C.red],
                  ["HSTS",            modalData.hsts,         modalData.hsts === "Enabled" ? C.green : C.red],
                  ["CSP",             modalData.csp,          modalData.csp === "Enabled" ? C.green : C.amber],
                  ["X-Frame-Options", modalData.x_frame,      (modalData.x_frame === "Missing" || modalData.x_frame === "Error") ? C.amber : C.green],
                  ["X-Content-Type",  modalData.x_content,    (modalData.x_content === "Missing" || modalData.x_content === "Error") ? C.amber : C.green],
                  ["Chain Trust",     modalData.chain,        modalData.chain === "Trusted" ? C.green : modalData.chain === "Untrusted" ? C.red : C.text2],
                  ["Chain Depth",     modalData.chain_depth,  C.amber],
                  ["DNSSEC",          modalData.dnssec,       modalData.dnssec === "Enabled" ? C.green : C.amber],
                  ["CAA Status",      modalData.caa,          modalData.caa === "Configured" ? C.green : C.amber],
                  ["CAA Records",     modalData.caa_records,  C.text2],
                  ["Open Ports",      modalData.ports,        C.text2],
                ].map(([label, value, color]) => (
                  <Box key={label} sx={{ display: "flex", justifyContent: "space-between", alignItems: "baseline",
                    gap: 2, borderBottom: `1px solid ${C.border}`, py: 0.9 }}>
                    <Typography sx={{ ...RAJA, color: C.text2, fontSize: "0.78em", letterSpacing: "0.08em", flexShrink: 0 }}>
                      {label}
                    </Typography>
                    <Typography sx={{ ...MONO, color, fontWeight: 600, fontSize: "0.76em", textAlign: "right" }}>
                      {value || "N/A"}
                    </Typography>
                  </Box>
                ))}

                {/* Per-domain score progress bar */}
                <Box sx={{ mt: 2.5 }}>
                  <Box sx={{ display: "flex", justifyContent: "space-between", mb: 1 }}>
                    <Typography sx={{ ...RAJA, color: C.text2, fontSize: "0.72em", letterSpacing: "0.18em" }}>SECURITY SCORE</Typography>
                    <Typography sx={{ ...MONO, color: scoreColor(modalData.score), fontSize: "0.8em", fontWeight: 700 }}>{modalData.score}%</Typography>
                  </Box>
                  <LinearProgress variant="determinate" value={modalData.score}
                    sx={{ height: 4, borderRadius: 0, bgcolor: C.surf3,
                      "& .MuiLinearProgress-bar": { bgcolor: scoreColor(modalData.score), transition: "transform 0.8s ease" }
                    }} />
                </Box>
              </>
            )}
          </DialogContent>
        </Dialog>

        {/* ── API Pen Test modal ──────────────────────────────────────────────── */}
        {/* Triggered by the PEN TEST button in the header. The operator enters a
            target base URL; the backend probes the OWASP wordlist without any
            Authorization header and returns every path that responded HTTP 200. */}
        <Dialog
          open={pentestOpen}
          onClose={() => !pentestLoading && setPentestOpen(false)}
          maxWidth="md"
          fullWidth
          PaperProps={{ sx: { bgcolor: C.surf2, border: `1px solid ${C.red}40`, borderRadius: 1 } }}
        >
          <DialogTitle sx={{ ...RAJA, color: C.red, borderBottom: `1px solid ${C.border}`, py: 1.5, px: 3, fontSize: "0.95em", letterSpacing: "0.15em" }}>
            API PEN TEST
            <Box component="span" sx={{ ...RAJA, color: C.text3, ml: 1.5, fontWeight: 500, fontSize: "0.85em" }}>
              / UNPROTECTED ENDPOINT SCANNER
            </Box>
            <IconButton
              aria-label="Close pen test dialog"
              onClick={() => !pentestLoading && setPentestOpen(false)}
              sx={{ position: "absolute", right: 8, top: 8, color: C.text2, "&:hover": { color: C.text } }}
            >
              <CloseIcon fontSize="small" />
            </IconButton>
          </DialogTitle>

          <DialogContent sx={{ px: 3, pt: 2.5, pb: 3 }}>

            {/* Authorized-use warning */}
            <Box sx={{ mb: 2.5, p: 1.5, bgcolor: `${C.red}0c`, border: `1px solid ${C.red}30`, borderRadius: 1 }}>
              <Typography sx={{ ...MONO, color: `${C.red}cc`, fontSize: "0.7em", lineHeight: 1.8 }}>
                WARNING: Use only on systems you own or have explicit written authorization to test.
                Unauthorized scanning may be illegal. Based on OWASP API Security Top 10 — API2:2023 Broken Authentication.
              </Typography>
            </Box>

            {/* Pre-filled mode: target comes from a row button click — no typing needed */}
            {pentestPreFilled ? (
              <>
                <Box sx={{ mb: 2, p: 1.5, bgcolor: C.surf3, border: `1px solid ${C.border2}`, borderRadius: 1 }}>
                  <Typography sx={{ ...RAJA, color: C.text3, fontSize: "0.6em", letterSpacing: "0.18em", mb: 0.5 }}>
                    TARGET
                  </Typography>
                  <Typography sx={{ ...MONO, color: C.amber, fontSize: "0.88em", wordBreak: "break-all" }}>
                    {pentestTarget}
                  </Typography>
                </Box>
                {/* Only show START SCAN while results are not yet loaded */}
                {!pentestResults && (
                  <Button
                    variant="contained"
                    fullWidth
                    onClick={runPentest}
                    disabled={pentestLoading}
                    sx={{
                      mb: 2.5, bgcolor: C.red, color: "#fff",
                      fontSize: "0.82em", letterSpacing: "0.18em", py: 1.2,
                      "&:hover": { bgcolor: "#e01020" },
                      "&.Mui-disabled": { bgcolor: `${C.red}25`, color: `${C.red}50` },
                    }}
                  >
                    START SCAN
                  </Button>
                )}
              </>
            ) : (
              /* Manual mode: operator types the target URL */
              <Box sx={{ display: "flex", gap: 1.5, alignItems: "flex-start", mb: 2.5 }}>
                <TextField
                  value={pentestTarget}
                  onChange={e => { setPentestTarget(e.target.value); setPentestTargetError(null) }}
                  onKeyDown={e => e.key === "Enter" && !pentestLoading && runPentest()}
                  placeholder="https://api.example.com"
                  size="small"
                  fullWidth
                  disabled={pentestLoading}
                  error={Boolean(pentestTargetError)}
                  helperText={pentestTargetError || " "}
                  slotProps={{ htmlInput: { "aria-label": "Target URL for pen test" } }}
                  sx={{
                    "& .MuiOutlinedInput-root": {
                      ...MONO, color: C.text, fontSize: "0.85em",
                      "& fieldset":             { borderColor: pentestTargetError ? C.red : C.border2 },
                      "&:hover fieldset":       { borderColor: pentestTargetError ? C.red : C.amber },
                      "&.Mui-focused fieldset": { borderColor: pentestTargetError ? C.red : C.amber },
                    },
                    "& input::placeholder":      { color: C.text3, opacity: 1 },
                    "& .MuiFormHelperText-root": { ...MONO, color: C.red, mt: 0.4, fontSize: "0.68em" },
                  }}
                />
                <Button
                  variant="contained"
                  onClick={runPentest}
                  disabled={pentestLoading}
                  sx={{
                    bgcolor: C.red, color: "#fff", mt: "2px", flexShrink: 0,
                    fontSize: "0.78em", letterSpacing: "0.12em", whiteSpace: "nowrap",
                    "&:hover": { bgcolor: "#e01020" },
                    "&.Mui-disabled": { bgcolor: `${C.red}25`, color: `${C.red}50` },
                  }}
                >
                  RUN TEST
                </Button>
              </Box>
            )}

            {/* Loading beam */}
            {pentestLoading && (
              <Box sx={{ textAlign: "center", py: 4 }}>
                <Box sx={{ position: "relative", width: "100%", height: 3, bgcolor: C.surf3, overflow: "hidden", mb: 3, borderRadius: 0 }}>
                  <Box sx={{
                    position: "absolute", top: 0, bottom: 0, width: "40%",
                    background: `linear-gradient(90deg, transparent, ${C.red}, transparent)`,
                    animation: `${scanBeam} 2s ease-in-out infinite`,
                  }} />
                </Box>
                <Typography sx={{ ...RAJA, color: C.red, letterSpacing: "0.3em", fontSize: "0.9em" }}>
                  SCANNING ENDPOINTS
                  <Box component="span" sx={{ "&::after": { content: '"."', animation: `${dotsAnim} 1.5s steps(3, end) infinite` } }} />
                </Typography>
                <Typography sx={{ ...MONO, color: C.text3, fontSize: "0.68em", mt: 0.8 }}>
                  Probing unauthenticated API endpoint wordlist against {pentestTarget}
                </Typography>
              </Box>
            )}

            {/* Results panel */}
            {pentestResults && !pentestLoading && (
              <>
                {/* Summary stat cards */}
                <Box sx={{ display: "flex", gap: 1.5, mb: 2.5, flexWrap: "wrap" }}>
                  {[
                    { label: "ENDPOINTS PROBED",  value: pentestResults.total_probed,           color: C.text2  },
                    { label: "VULNERABLE",         value: pentestResults.total_vulnerable,        color: pentestResults.total_vulnerable > 0 ? C.red : C.green },
                    { label: "SCAN DURATION",      value: `${pentestResults.scan_duration_seconds}s`, color: C.amber  },
                  ].map(({ label, value, color }) => (
                    <Box key={label} sx={{ flex: 1, minWidth: 120, textAlign: "center", p: 1.5,
                      bgcolor: C.surf3, border: `1px solid ${C.border}`, borderRadius: 1 }}>
                      <Typography sx={{ ...RAJA, color: C.text3, fontSize: "0.58em", letterSpacing: "0.18em", mb: 0.4 }}>
                        {label}
                      </Typography>
                      <Typography sx={{ ...MONO, color, fontSize: "1.8em", fontWeight: 700, lineHeight: 1 }}>
                        {value}
                      </Typography>
                    </Box>
                  ))}
                </Box>

                {/* No vulnerabilities — green confirmation */}
                {pentestResults.total_vulnerable === 0 && (
                  <Box sx={{ textAlign: "center", py: 3, bgcolor: C.greenBg,
                    border: `1px solid ${C.green}30`, borderRadius: 1 }}>
                    <Typography sx={{ ...RAJA, color: C.green, letterSpacing: "0.2em", fontSize: "0.82em" }}>
                      ALL ENDPOINTS RETURNED 401 / 403
                    </Typography>
                    <Typography sx={{ ...MONO, color: C.text3, fontSize: "0.7em", mt: 0.6 }}>
                      No unprotected endpoints detected on {pentestResults.target}
                    </Typography>
                  </Box>
                )}

                {/* Vulnerability findings table */}
                {pentestResults.total_vulnerable > 0 && (
                  <>
                    <Box sx={{ mb: 1.5, display: "flex", alignItems: "center", gap: 1 }}>
                      <Box sx={{
                        width: 7, height: 7, borderRadius: "50%",
                        bgcolor: C.red, boxShadow: `0 0 8px ${C.red}`,
                        animation: `${blinkDot} 1.8s ease-in-out infinite`,
                      }} />
                      <Typography sx={{ ...RAJA, color: C.red, fontSize: "0.72em", letterSpacing: "0.2em" }}>
                        CRITICAL VULNERABILITIES DETECTED — ENDPOINTS RESPOND 200 WITHOUT AUTHENTICATION
                      </Typography>
                    </Box>

                    <TableContainer component={Paper} sx={{
                      bgcolor: C.surf3, border: `1px solid ${C.red}35`, borderRadius: 1,
                      maxHeight: 340, overflow: "auto",
                    }}>
                      <Table size="small" stickyHeader>
                        <TableHead>
                          <TableRow>
                            {["Path", "Status", "Content-Type", "Resp. Time", "Finding"].map(h => (
                              <TableCell key={h} sx={{ ...thSx, color: C.red, bgcolor: C.surf3 }}>{h}</TableCell>
                            ))}
                          </TableRow>
                        </TableHead>
                        <TableBody>
                          {pentestResults.vulnerabilities.map((v, i) => (
                            <TableRow key={i}>
                              <TableCell sx={{ ...MONO, color: C.text, fontSize: "0.78em",
                                borderBottom: `1px solid ${C.border}`, py: 1, px: 2 }}>
                                {v.path}
                              </TableCell>
                              <TableCell sx={{ ...MONO, color: C.red, fontWeight: 700, fontSize: "0.78em",
                                borderBottom: `1px solid ${C.border}`, py: 1, px: 2 }}>
                                {v.status_code} OK
                              </TableCell>
                              <TableCell sx={{ ...MONO, color: C.text2, fontSize: "0.75em",
                                borderBottom: `1px solid ${C.border}`, py: 1, px: 2 }}>
                                {v.content_type}
                              </TableCell>
                              <TableCell sx={{ ...MONO, color: C.amber, fontSize: "0.75em",
                                borderBottom: `1px solid ${C.border}`, py: 1, px: 2 }}>
                                {v.response_time_ms}ms
                              </TableCell>
                              <TableCell sx={{ ...MONO, color: `${C.red}cc`, fontSize: "0.7em",
                                borderBottom: `1px solid ${C.border}`, py: 1, px: 2 }}>
                                {v.finding}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </TableContainer>
                  </>
                )}
              </>
            )}

          </DialogContent>
        </Dialog>

        {/* ── List-detail modals ───────────────────────────────────────────── */}
        {/* One modal each for expired, expiring, and secure domain lists.
            Configured via the listModals memo so all three share the same
            template and only differ in title, accent color, and HTML content. */}
        {listModals.map(({ open, setOpen, title, color, html }) => (
          <Dialog key={title} open={open} onClose={() => setOpen(false)} maxWidth="md" fullWidth
            PaperProps={{ sx: { bgcolor: C.surf2, border: `1px solid ${C.border2}`, borderRadius: 1, maxHeight: "80vh" } }}>
            <DialogTitle sx={{ ...RAJA, color, borderBottom: `1px solid ${C.border}`, py: 1.5, px: 3, fontSize: "0.95em", letterSpacing: "0.15em" }}>
              {title}
              <IconButton aria-label="Close dialog" onClick={() => setOpen(false)}
                sx={{ position: "absolute", right: 8, top: 8, color: C.text2, "&:hover": { color: C.text } }}>
                <CloseIcon fontSize="small" />
              </IconButton>
            </DialogTitle>
            <DialogContent sx={{ px: 3, pt: 2, pb: 3 }}>
              <TableContainer sx={{ ...injectedTableSx }}>
                <Table>
                  <TableHead>
                    <TableRow>
                      {["Domain", "Expiry Date", "Days Left"].map(h => (
                        <TableCell key={h} sx={thSx}>{h}</TableCell>
                      ))}
                    </TableRow>
                  </TableHead>
                  {/* SECURITY NOTE: Renders raw HTML from the backend. XSS risk if the API is compromised.
                      Fix requires the backend to return structured JSON rows instead of HTML strings. */}
                  <TableBody dangerouslySetInnerHTML={{ __html: html }} />
                </Table>
              </TableContainer>
            </DialogContent>
          </Dialog>
        ))}

        {/* ── Error snackbar ───────────────────────────────────────────────── */}
        {/* Auto-dismisses after 6 s; also has a manual close button. */}
        <Snackbar open={Boolean(error)} onClose={() => setError(null)} autoHideDuration={6000}
          anchorOrigin={{ vertical: "bottom", horizontal: "center" }}>
          <Alert onClose={() => setError(null)} severity="error" variant="filled"
            sx={{ ...MONO, bgcolor: C.redBg, border: `1px solid ${C.red}50`, color: C.text, fontSize: "0.78em",
              "& .MuiAlert-icon": { color: C.red } }}>
            {error}
          </Alert>
        </Snackbar>

      </Box>
    </ThemeProvider>
  )
}
