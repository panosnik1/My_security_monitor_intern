import { useState, useEffect, useCallback, useMemo } from "react"
import {
  Box, Container, Typography, TextField, Button, Chip,
  Card, CardContent, Table, TableBody, TableCell,
  TableContainer, TableHead, TableRow, Paper, Tabs, Tab,
  Dialog, DialogContent, DialogTitle, IconButton, LinearProgress,
  CircularProgress, Snackbar, Alert, Tooltip, Fade,
  FormControlLabel, Switch
} from "@mui/material"
import { createTheme, ThemeProvider } from "@mui/material/styles"
import { keyframes } from "@emotion/react"
import CloseIcon from "@mui/icons-material/Close"
import AddIcon from "@mui/icons-material/Add"
import SearchIcon from "@mui/icons-material/Search"
import RefreshIcon from "@mui/icons-material/Refresh"

const theme = createTheme({
  palette: {
    mode: "dark",
    primary: { main: "#cc9900" },
    background: { default: "#0a0a0a", paper: "#111111" },
    error: { main: "#f91010" },
    success: { main: "#17911b" },
    warning: { main: "#cc9900" },
  },
  typography: { fontFamily: "Arial, sans-serif" },
  components: {
    MuiCard: { styleOverrides: { root: { boxShadow: "0 4px 20px rgba(0,0,0,0.5)" } } },
    MuiButton: { styleOverrides: { root: { boxShadow: "0 4px 12px rgba(0,0,0,0.4)" } } },
    MuiPaper: { styleOverrides: { root: { boxShadow: "0 4px 20px rgba(0,0,0,0.5)" } } },
  }
})

const DOMAIN_REGEX = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/

const pulse = keyframes`
  0%, 100% { opacity: 1; }
  50% { opacity: 0.4; }
`

const dotsAnim = keyframes`
  0%   { content: "."; }
  33%  { content: ".."; }
  66%  { content: "..."; }
  100% { content: "."; }
`

export default function App() {
  const [domainsList, setDomainsList] = useState([])
  const [inputValue, setInputValue] = useState("")
  const [loading, setLoading] = useState(false)
  const [activeTab, setActiveTab] = useState(0)
  const [dashboardVisible, setDashboardVisible] = useState(false)
  const [modalOpen, setModalOpen] = useState(false)
  const [modalData, setModalData] = useState(null)
  const [redModalOpen, setRedModalOpen] = useState(false)
  const [orangeModalOpen, setOrangeModalOpen] = useState(false)
  const [greenModalOpen, setGreenModalOpen] = useState(false)
  const [error, setError] = useState(null)
  const [inputError, setInputError] = useState(null)
  const [quickScan, setQuickScan] = useState(false)

  const [data, setData] = useState({
    expired_count: 0,
    expiring_count: 0,
    active_count: 0,
    dnssec_count: 0,
    caa_count: 0,
    chain_trusted_count: 0,
    success_rate: 0,
    ssl_table_html: "",
    security_table_html: "",
    dns_table_html: "",
    expired_list_html: "",
    expiring_list_html: "",
    active_list_html: "",
    found_domains: []
  })

  const addDomain = () => {
    const d = inputValue.trim()
    if (!d) return
    if (!DOMAIN_REGEX.test(d)) {
      setInputError("Enter a valid domain (e.g. evloader.com)")
      return
    }
    if (domainsList.includes(d)) {
      setInputError(`${d} is already in the list`)
      return
    }
    setInputError(null)
    setDomainsList([...domainsList, d])
    setInputValue("")
  }

  const removeDomain = (d) => {
    setDomainsList(domainsList.filter(x => x !== d))
    setDashboardVisible(false)
  }

  const clearAll = () => {
    setDomainsList([])
    setDashboardVisible(false)
    setError(null)
    setInputError(null)
  }

  const updateData = (result) => {
    setData(result)
    setDashboardVisible(true)
    setLoading(false)
  }

  const scanDomains = async () => {
    if (domainsList.length === 0) return
    setLoading(true)
    setError(null)
    setDashboardVisible(false)
    try {
      const url = `http://localhost:8000/scan?domains=${domainsList.join(",")}&skip_discovery=${quickScan}`
      const res = await fetch(url)
      if (!res.ok) throw new Error(`Server error: ${res.status} ${res.statusText}`)
      const result = await res.json()
      updateData(result)
    } catch (err) {
      setError(err.message)
      setLoading(false)
    }
  }

  const openSecurityModal = useCallback((domain, expiry, tls, hsts, csp, x_frame, x_content, ports, score, chain, chain_depth, dnssec, caa, caa_records) => {
    setModalData({ domain, expiry, tls, hsts, csp, x_frame, x_content, ports, score, chain, chain_depth, dnssec, caa, caa_records })
    setModalOpen(true)
  }, [])

  useEffect(() => {
    window.openSecurityModal = openSecurityModal
    return () => { delete window.openSecurityModal }
  }, [openSecurityModal])

  const scoreColor = (score) => {
    if (score < 50) return "#f91010"
    if (score < 85) return "#cc9900"
    return "#17911b"
  }

  const listModals = useMemo(() => [
    { open: redModalOpen, setOpen: setRedModalOpen, title: "EXPIRED / ERROR DOMAINS", color: "#f91010", html: data.expired_list_html },
    { open: orangeModalOpen, setOpen: setOrangeModalOpen, title: "EXPIRING SOON DOMAINS", color: "#cc9900", html: data.expiring_list_html },
    { open: greenModalOpen, setOpen: setGreenModalOpen, title: "SECURE DOMAINS", color: "#17911b", html: data.active_list_html },
  ], [redModalOpen, orangeModalOpen, greenModalOpen, data])

  return (
    <ThemeProvider theme={theme}>
      <Box sx={{ bgcolor: "background.default", minHeight: "100vh" }}>

        {/* ── Header ── */}
        <Box sx={{ bgcolor: "#000", borderBottom: "4px solid #cc9900", py: 3, textAlign: "center" }}>
          <Typography variant="h4" sx={{ color: "#cc9900", fontWeight: "bold", mb: 2 }}>
            EV Loader - Security Monitoring System
          </Typography>
          <Box sx={{ display: "flex", justifyContent: "center", gap: 1, flexWrap: "wrap", alignItems: "flex-start" }}>
            <TextField
              value={inputValue}
              onChange={e => { setInputValue(e.target.value); setInputError(null) }}
              onKeyDown={e => e.key === "Enter" && addDomain()}
              placeholder="e.g. evloader.com"
              size="small"
              error={Boolean(inputError)}
              helperText={inputError || " "}
              slotProps={{
                htmlInput: { "aria-label": "Domain name input" },
                formHelperText: { "aria-live": "polite" }
              }}
              sx={{
                width: 280,
                "& .MuiOutlinedInput-root": {
                  color: "white",
                  "& fieldset": { borderColor: inputError ? "#f91010" : "#cc9900", borderWidth: 2 },
                  "&:hover fieldset": { borderColor: inputError ? "#f91010" : "#cc9900" },
                },
                "& input::placeholder": { color: "#888" },
                "& .MuiFormHelperText-root": { color: "#f91010", mt: 0.5 }
              }}
            />
            <Button
              variant="contained"
              onClick={addDomain}
              startIcon={<AddIcon />}
              aria-label="Add domain to scan list"
              sx={{ bgcolor: "#cc9900", color: "#000", "&:hover": { bgcolor: "#b8860b" }, mt: "2px" }}
            >
              ADD
            </Button>
            <Button
              variant="outlined"
              onClick={scanDomains}
              startIcon={<SearchIcon />}
              disabled={domainsList.length === 0}
              sx={{ borderColor: "#cc9900", color: "#cc9900", "&:hover": { borderColor: "#cc9900", bgcolor: "rgba(204,153,0,0.1)" }, mt: "2px" }}
            >
              SCAN
            </Button>
            {domainsList.length > 0 && (
              <Chip
                label={`${domainsList.length} queued`}
                size="small"
                sx={{ bgcolor: "rgba(204,153,0,0.15)", color: "#cc9900", border: "1px solid #cc9900", fontSize: "0.75em", mt: "6px" }}
              />
            )}
          </Box>
          <Box sx={{ mt: 1, display: "flex", justifyContent: "center" }}>
            <Tooltip title="Quick Scan checks only the domains you entered — skips subdomain discovery. Faster but less thorough." placement="bottom" arrow>
              <FormControlLabel
                control={
                  <Switch
                    checked={quickScan}
                    onChange={e => setQuickScan(e.target.checked)}
                    size="small"
                    sx={{
                      "& .MuiSwitch-switchBase.Mui-checked": { color: "#cc9900" },
                      "& .MuiSwitch-switchBase.Mui-checked + .MuiSwitch-track": { bgcolor: "#cc9900" },
                    }}
                  />
                }
                label={
                  <Typography sx={{ color: quickScan ? "#cc9900" : "#555", fontSize: "0.78em", letterSpacing: 1 }}>
                    QUICK SCAN
                  </Typography>
                }
              />
            </Tooltip>
          </Box>
          <Box sx={{ mt: 0.5 }}>
            {domainsList.map(d => (
              <Chip key={d} label={d} onDelete={() => removeDomain(d)}
                sx={{ m: 0.5, bgcolor: "#222", color: "#cc9900", border: "1px solid #cc9900",
                  "& .MuiChip-deleteIcon": { color: "#f91010" } }} />
            ))}
          </Box>
          {domainsList.length > 1 && (
            <Box sx={{ mt: 0.5 }}>
              <Button
                size="small"
                onClick={clearAll}
                sx={{ color: "#555", fontSize: "0.75em", textTransform: "none",
                  "&:hover": { color: "#f91010", bgcolor: "transparent" } }}
              >
                Clear all
              </Button>
            </Box>
          )}
        </Box>

        {/* ── Empty state ── */}
        {!loading && !dashboardVisible && (
          <Box sx={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", py: 12, gap: 3 }}>
            <Box sx={{
              width: 80, height: 80, borderRadius: "50%",
              border: "3px solid #cc9900",
              display: "flex", alignItems: "center", justifyContent: "center",
              opacity: 0.4
            }}>
              <SearchIcon sx={{ fontSize: 40, color: "#cc9900" }} />
            </Box>
            <Typography variant="h6" sx={{ color: "#555", fontWeight: "bold", letterSpacing: 2 }}>
              NO SCAN DATA
            </Typography>
            <Typography sx={{ color: "#444", fontSize: "0.9em", maxWidth: 340, textAlign: "center" }}>
              Add one or more domains above and press SCAN to begin monitoring.
            </Typography>
            {domainsList.length > 0 && (
              <Button variant="outlined" onClick={scanDomains} startIcon={<SearchIcon />}
                sx={{ borderColor: "#cc9900", color: "#cc9900", "&:hover": { borderColor: "#cc9900", bgcolor: "rgba(204,153,0,0.1)" } }}>
                SCAN {domainsList.length} DOMAIN{domainsList.length !== 1 ? "S" : ""}
              </Button>
            )}
          </Box>
        )}

        {/* ── Loading ── */}
        {loading && (
          <Box sx={{ textAlign: "center", py: 8 }}>
            <CircularProgress
              sx={{ color: "#cc9900", animation: `${pulse} 1.5s ease-in-out infinite` }}
              size={60}
            />
            <Typography sx={{ color: "#cc9900", mt: 2, fontSize: "1.2em", letterSpacing: 2 }}>
              SCANNING
              <Box component="span" sx={{
                "&::after": { content: '"."', animation: `${dotsAnim} 1.5s steps(3, end) infinite` }
              }} />
            </Typography>
            <Typography sx={{ color: "#555", mt: 1, fontSize: "0.85em" }}>
              Checking {domainsList.length} domain{domainsList.length !== 1 ? "s" : ""}
            </Typography>
          </Box>
        )}

        {/* ── Dashboard ── */}
        <Fade in={dashboardVisible && !loading} timeout={400}>
          <Box>
            {dashboardVisible && !loading && (
              <>
                <Container maxWidth="lg" sx={{ py: 3 }}>
                  <Box sx={{ display: "flex", gap: 3, justifyContent: "center", flexWrap: "wrap" }}>

                    <Tooltip title="Click to view expired / error domains" placement="top" arrow>
                      <Card
                        role="button"
                        tabIndex={0}
                        aria-label={`View expired domains (${data.expired_count} total)`}
                        onClick={() => setRedModalOpen(true)}
                        onKeyDown={e => (e.key === "Enter" || e.key === " ") && setRedModalOpen(true)}
                        sx={{
                          bgcolor: "#1a0000", border: "1px solid #f91010", cursor: "pointer", flex: 1,
                          minWidth: 220, maxWidth: 280, textAlign: "center",
                          boxShadow: "0 6px 25px rgba(249,16,16,0.3)",
                          transition: "transform 0.2s",
                          "&:hover": { transform: "scale(1.05)" },
                          "&:focus-visible": { outline: "2px solid #cc9900", outlineOffset: 2 }
                        }}
                      >
                        <CardContent>
                          <Typography variant="subtitle2" sx={{ color: "#f91010", letterSpacing: 2, mb: 1 }}>
                            EXPIRED / ERROR
                          </Typography>
                          <Typography variant="h2" sx={{ color: "white", fontWeight: "bold" }}>
                            {data.expired_count}
                          </Typography>
                        </CardContent>
                      </Card>
                    </Tooltip>

                    <Tooltip title="Click to view expiring soon domains" placement="top" arrow>
                      <Card
                        role="button"
                        tabIndex={0}
                        aria-label={`View expiring soon domains (${data.expiring_count} total)`}
                        onClick={() => setOrangeModalOpen(true)}
                        onKeyDown={e => (e.key === "Enter" || e.key === " ") && setOrangeModalOpen(true)}
                        sx={{
                          bgcolor: "#1a1000", border: "1px solid #cc9900", cursor: "pointer", flex: 1,
                          minWidth: 220, maxWidth: 280, textAlign: "center",
                          boxShadow: "0 6px 25px rgba(204,153,0,0.3)",
                          transition: "transform 0.2s",
                          "&:hover": { transform: "scale(1.05)" },
                          "&:focus-visible": { outline: "2px solid #cc9900", outlineOffset: 2 }
                        }}
                      >
                        <CardContent>
                          <Typography variant="subtitle2" sx={{ color: "#cc9900", letterSpacing: 2, mb: 1 }}>
                            EXPIRING SOON
                          </Typography>
                          <Typography variant="h2" sx={{ color: "white", fontWeight: "bold" }}>
                            {data.expiring_count}
                          </Typography>
                        </CardContent>
                      </Card>
                    </Tooltip>

                    <Tooltip title="Click to view secure domains" placement="top" arrow>
                      <Card
                        role="button"
                        tabIndex={0}
                        aria-label={`View secure domains (${data.active_count} total)`}
                        onClick={() => setGreenModalOpen(true)}
                        onKeyDown={e => (e.key === "Enter" || e.key === " ") && setGreenModalOpen(true)}
                        sx={{
                          bgcolor: "#001a00", border: "1px solid #17911b", cursor: "pointer", flex: 1,
                          minWidth: 220, maxWidth: 280, textAlign: "center",
                          boxShadow: "0 6px 25px rgba(23,145,27,0.3)",
                          transition: "transform 0.2s",
                          "&:hover": { transform: "scale(1.05)" },
                          "&:focus-visible": { outline: "2px solid #cc9900", outlineOffset: 2 }
                        }}
                      >
                        <CardContent>
                          <Typography variant="subtitle2" sx={{ color: "#17911b", letterSpacing: 2, mb: 1 }}>
                            SECURE
                          </Typography>
                          <Typography variant="h2" sx={{ color: "white", fontWeight: "bold" }}>
                            {data.active_count}
                          </Typography>
                        </CardContent>
                      </Card>
                    </Tooltip>

                  </Box>
                </Container>

                <Box sx={{ bgcolor: "#1a1a1a", borderTop: "1px solid #333", borderBottom: "1px solid #333" }}>
                  <Tabs value={activeTab} onChange={(e, v) => setActiveTab(v)} centered
                    sx={{ "& .MuiTab-root": { color: "#888", fontWeight: "bold" },
                      "& .Mui-selected": { color: "#cc9900" },
                      "& .MuiTabs-indicator": { bgcolor: "#cc9900" } }}>
                    <Tab label="SSL MONITOR" />
                    <Tab label="SECURITY CONTROLLER" />
                  </Tabs>
                </Box>

                <Container maxWidth="lg" sx={{ py: 3 }}>

                  {activeTab === 0 && (
                    <TableContainer component={Paper} sx={{ bgcolor: "#111", boxShadow: "0 4px 20px rgba(0,0,0,0.5)" }}>
                      <Table>
                        <TableHead>
                          <TableRow sx={{ bgcolor: "#000" }}>
                            {["Domain", "Expiry Date", "TLS Version", "Certificate Issuer"].map(h => (
                              <TableCell key={h} sx={{ color: "#cc9900", fontWeight: "bold", textTransform: "uppercase" }}>
                                {h}
                              </TableCell>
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

                  {activeTab === 1 && (
                    <>
                      <Box sx={{ mb: 3 }}>
                        <Box sx={{ display: "flex", justifyContent: "space-between", mb: 0.5 }}>
                          <Typography sx={{ color: "#888", fontSize: "0.85em", letterSpacing: 1, textTransform: "uppercase" }}>
                            System Health
                          </Typography>
                          <Typography sx={{
                            color: data.success_rate < 50 ? "#f91010" : data.success_rate < 85 ? "#cc9900" : "#17911b",
                            fontWeight: "bold", fontSize: "0.9em"
                          }}>
                            {data.success_rate}%
                          </Typography>
                        </Box>
                        <LinearProgress variant="determinate" value={data.success_rate}
                          sx={{ height: 25, borderRadius: 20, bgcolor: "#333", border: "2px solid #cc9900",
                            "& .MuiLinearProgress-bar": {
                              bgcolor: data.success_rate < 50 ? "#f91010" : data.success_rate < 85 ? "#cc9900" : "#17911b",
                              borderRadius: 20
                            }
                          }} />
                      </Box>
                      <TableContainer component={Paper} sx={{ bgcolor: "#111", boxShadow: "0 4px 20px rgba(0,0,0,0.5)" }}>
                        <Table>
                          <TableHead>
                            <TableRow sx={{ bgcolor: "#000" }}>
                              {["Domain", "Expiry Date", "Security Score"].map(h => (
                                <TableCell key={h} sx={{ color: "#cc9900", fontWeight: "bold", textTransform: "uppercase" }}>
                                  {h}
                                </TableCell>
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

<Box sx={{ display: "flex", justifyContent: "center", mt: 4 }}>
                    <Button variant="outlined" onClick={scanDomains} startIcon={<RefreshIcon />}
                      disabled={domainsList.length === 0}
                      sx={{ borderColor: "#cc9900", borderWidth: 3, color: "#cc9900", fontWeight: "bold", px: 4, py: 1.5,
                        "&:hover": { borderColor: "#cc9900", bgcolor: "rgba(204,153,0,0.1)" } }}>
                      RESCAN
                    </Button>
                  </Box>

                </Container>
              </>
            )}
          </Box>
        </Fade>

        {/* ── Security detail modal ── */}
        <Dialog open={modalOpen} onClose={() => setModalOpen(false)} maxWidth="sm" fullWidth
          PaperProps={{ sx: { bgcolor: "#000", border: "4px solid #cc9900", borderRadius: 2 } }}>
          <DialogTitle sx={{ color: "#cc9900", borderBottom: "2px solid #333" }}>
            {modalData?.domain} - Deep Dive
            <IconButton aria-label="Close dialog" onClick={() => setModalOpen(false)} sx={{ position: "absolute", right: 8, top: 8, color: "white" }}>
              <CloseIcon />
            </IconButton>
          </DialogTitle>
          <DialogContent>
            {modalData && (
              <>
                {[
                  ["Expiry Date",     modalData.expiry                || "N/A", "#cc9900"],
                  ["TLS Version",     modalData.tls                   || "N/A",
                    modalData.tls === "TLSv1.3" ? "#17911b" : modalData.tls === "TLSv1.2" ? "#cc9900" : "#f91010"],
                  ["HSTS",            modalData.hsts                  || "N/A",
                    modalData.hsts === "Enabled" ? "#17911b" : "#f91010"],
                  ["CSP",             modalData.csp                   || "N/A",
                    modalData.csp === "Enabled" ? "#17911b" : "#cc9900"],
                  ["X-Frame-Options", modalData.x_frame               || "N/A",
                    modalData.x_frame === "Missing" || modalData.x_frame === "Error" ? "#cc9900" : "#17911b"],
                  ["X-Content-Type",  modalData.x_content             || "N/A",
                    modalData.x_content === "Missing" || modalData.x_content === "Error" ? "#cc9900" : "#17911b"],
                  ["Chain Trust",     modalData.chain                 || "N/A",
                    modalData.chain === "Trusted" ? "#17911b" : modalData.chain === "Untrusted" ? "#f91010" : "#888"],
                  ["Chain Depth",     modalData.chain_depth           || "N/A", "#cc9900"],
                  ["DNSSEC",          modalData.dnssec                || "N/A",
                    modalData.dnssec === "Enabled" ? "#17911b" : "#cc9900"],
                  ["CAA Status",      modalData.caa                   || "N/A",
                    modalData.caa === "Configured" ? "#17911b" : "#cc9900"],
                  ["CAA Records",     modalData.caa_records           || "N/A", "#cc9900"],
                  ["Open Ports",      modalData.ports                 || "N/A", "#cc9900"],
                ].map(([label, value, color]) => (
                  <Box key={label} sx={{ display: "flex", justifyContent: "space-between", borderBottom: "1px solid #333", py: 1 }}>
                    <Typography sx={{ color: "white" }}>{label}:</Typography>
                    <Typography sx={{ color: color, fontWeight: "bold", textAlign: "right", maxWidth: "60%" }}>{value}</Typography>
                  </Box>
                ))}
                <Box sx={{ mt: 3 }}>
                  <LinearProgress variant="determinate" value={modalData.score}
                    sx={{ height: 30, borderRadius: 20, bgcolor: "#333", border: "2px solid #cc9900",
                      "& .MuiLinearProgress-bar": { bgcolor: scoreColor(modalData.score), borderRadius: 20 }
                    }} />
                  <Typography sx={{ textAlign: "center", color: "white", fontWeight: "bold", mt: 1 }}>
                    Security Score: {modalData.score}%
                  </Typography>
                </Box>
              </>
            )}
          </DialogContent>
        </Dialog>

        {/* ── List modals (expired / expiring / secure) ── */}
        {listModals.map(({ open, setOpen, title, color, html }) => (
          <Dialog key={title} open={open} onClose={() => setOpen(false)} maxWidth="md" fullWidth
            PaperProps={{ sx: { bgcolor: "#000", border: "4px solid #cc9900", borderRadius: 2, maxHeight: "80vh" } }}>
            <DialogTitle sx={{ color: color, borderBottom: "2px solid #333" }}>
              {title}
              <IconButton aria-label="Close dialog" onClick={() => setOpen(false)} sx={{ position: "absolute", right: 8, top: 8, color: "white" }}>
                <CloseIcon />
              </IconButton>
            </DialogTitle>
            <DialogContent>
              <TableContainer>
                <Table>
                  <TableHead>
                    <TableRow sx={{ bgcolor: "#000" }}>
                      {["Domain", "Expiry Date", "Days Left"].map(h => (
                        <TableCell key={h} sx={{ color: "#cc9900", fontWeight: "bold", textTransform: "uppercase" }}>
                          {h}
                        </TableCell>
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

        {/* ── Error snackbar ── */}
        <Snackbar
          open={Boolean(error)}
          onClose={() => setError(null)}
          autoHideDuration={6000}
          anchorOrigin={{ vertical: "bottom", horizontal: "center" }}
        >
          <Alert
            onClose={() => setError(null)}
            severity="error"
            variant="filled"
            sx={{ bgcolor: "#1a0000", border: "1px solid #f91010", color: "white",
              "& .MuiAlert-icon": { color: "#f91010" } }}
          >
            {error}
          </Alert>
        </Snackbar>

      </Box>
    </ThemeProvider>
  )
}
