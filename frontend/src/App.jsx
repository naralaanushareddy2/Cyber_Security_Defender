import { useState, useEffect, useCallback, useRef } from "react";
import "./App.css";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from "recharts";

// Dynamically resolve backend host so phones/laptops on the same Wi-Fi/Hotspot work seamlessly
const API_HOST =
  typeof window !== "undefined" && window.location.hostname
    ? window.location.hostname
    : "127.0.0.1";
const API_BASE = `http://${API_HOST}:5000/api`;

const ATTACKER_IPS = [
  "185.220.101.42",
  "45.155.205.93",
  "103.149.28.17",
  "194.26.135.88",
  "91.240.118.172",
];

const getRandomAttackerIp = () =>
  ATTACKER_IPS[Math.floor(Math.random() * ATTACKER_IPS.length)];

const getThreatBadgeClass = (category = "") => {
  const low = String(category).toLowerCase();
  if (low.includes("sql")) return "cat-badge cat-sqli";
  if (low.includes("xss") || low.includes("cross-site")) return "cat-badge cat-xss";
  if (low.includes("rate") || low.includes("ddos") || low.includes("burst"))
    return "cat-badge cat-ddos";
  if (low.includes("traversal")) return "cat-badge cat-traversal";
  if (low.includes("manual") || low.includes("blacklist") || low.includes("blocked"))
    return "cat-badge cat-manual";
  return "cat-badge cat-normal";
};

const normalizeStatusLabel = (status = "") => {
  const up = String(status).toUpperCase();
  if (up === "ACTIVE") return "Active";
  if (up === "FROZEN" || up === "BLOCKED") return "Frozen";
  return status || "Active";
};

const isAccountFrozen = (user) =>
  Boolean(user && user.role === "USER" && String(user.account_status).toUpperCase() !== "ACTIVE");

const isLocalhostHost = () =>
  typeof window !== "undefined" &&
  (window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1");

function App() {
  // Theme: "dark" | "light" | "pastel"
  const [theme, setTheme] = useState(() => localStorage.getItem("svb_theme") || "dark");

  // Auth & Session State
  const [currentUser, setCurrentUser] = useState(() => {
    try {
      const saved = localStorage.getItem("svb_user");
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const [adminToken, setAdminToken] = useState(() => localStorage.getItem("svb_admin_token") || "");
  const [authMode, setAuthMode] = useState("login"); // "login" | "register"
  const [authForm, setAuthForm] = useState({
    full_name: "",
    email: "",
    password: "",
    phone: "",
    address: "",
  });
  const [authError, setAuthError] = useState("");
  const [authSubmitting, setAuthSubmitting] = useState(false);

  // Navigation & Live Clock
  const [bottomTab, setBottomTab] = useState(() => {
    try {
      const saved = localStorage.getItem("svb_user");
      const parsed = saved ? JSON.parse(saved) : null;
      return parsed?.role === "ADMIN" ? "defender" : "home";
    } catch {
      return "home";
    }
  });
  const [attackSubTab, setAttackSubTab] = useState("launch"); // "launch" | "blocked"
  const [currentTime, setCurrentTime] = useState(new Date());

  // Banking State
  const [transactions, setTransactions] = useState([]);
  const [amount, setAmount] = useState("");
  const [note, setNote] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [txNotice, setTxNotice] = useState({ type: "", text: "" });
  const [txSubmitting, setTxSubmitting] = useState(false);

  // Global 403 Blocked Screen State (for real blocked attackers)
  const [globalBlocked, setGlobalBlocked] = useState(null);
  // Inline banner for Attack Simulation Lab spoofed-IP attacks
  const [simResult, setSimResult] = useState(null);
  const [attackRunning, setAttackRunning] = useState(false);

  // SOC & Admin State
  const [stats, setStats] = useState({
    total_requests: 0,
    allowed_requests: 0,
    blocked_requests: 0,
    active_bans: 0,
    threat_breakdown: [],
  });
  const [logs, setLogs] = useState([]);
  const [blockedIps, setBlockedIps] = useState([]);
  const [allCustomers, setAllCustomers] = useState([]);
  const [networkInfo, setNetworkInfo] = useState({
    host_ip: API_HOST,
    frontend_url: `http://${API_HOST}:5173`,
    backend_url: `http://${API_HOST}:5000`,
  });
  const [isOnline, setIsOnline] = useState(true);
  const [socFeedMode, setSocFeedMode] = useState("connecting"); // "sse" | "poll" | "connecting" | "offline"
  const [socNotice, setSocNotice] = useState({ type: "", text: "" });
  const [copiedUrl, setCopiedUrl] = useState(false);

  // Manual Block IP Form State
  const [manualIp, setManualIp] = useState("");
  const [manualCategory, setManualCategory] = useState("Manual Block");
  const [manualReason, setManualReason] = useState("");
  const [blockingManual, setBlockingManual] = useState(false);

  const searchActiveRef = useRef(false);
  const currentUserRef = useRef(currentUser);
  useEffect(() => {
    currentUserRef.current = currentUser;
  }, [currentUser]);

  const canViewSoc = Boolean(currentUser?.role === "ADMIN" || isLocalhostHost() || adminToken);

  // Theme side-effect
  useEffect(() => {
    document.body.className =
      theme === "light" ? "light-theme" : theme === "pastel" ? "pastel-theme" : "";
    localStorage.setItem("svb_theme", theme);
  }, [theme]);

  // Live clock
  useEffect(() => {
    const timer = setInterval(() => setCurrentTime(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  // Centralized fetch wrapper with global 403 interception
  const apiFetch = useCallback(
    async (endpoint, options = {}) => {
      const { skipGlobalBlock = false, headers: customHeaders = {}, ...rest } = options;
      const headers = { ...customHeaders };
      if (rest.body && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
      }
      const token = adminToken || localStorage.getItem("svb_admin_token") || "";
      if (token && !headers["X-Admin-Token"]) {
        headers["X-Admin-Token"] = token;
      }

      const res = await fetch(`${API_BASE}${endpoint}`, {
        ...rest,
        headers,
      });

      let data = null;
      const rawText = await res.text();
      if (rawText) {
        try {
          data = JSON.parse(rawText);
        } catch {
          data = { rawText };
        }
      }

      if (res.status === 403 && !skipGlobalBlock) {
        setGlobalBlocked({
          ip: data?.ip || data?.ip_address || "Unknown IP",
          threat_category: data?.threat_category || data?.threat || "Blocked IP",
          reason: data?.reason || data?.message || "Blocked by SafeVault WAF security rules.",
          timestamp: data?.timestamp || new Date().toISOString().replace("T", " ").slice(0, 19),
          message: data?.message || "Access Denied — IP Blocked by SafeVault WAF.",
        });
      }

      if (res.ok || res.status === 403 || res.status === 423 || res.status === 400 || res.status === 401) {
        setIsOnline(true);
      }

      return { res, data };
    },
    [adminToken]
  );

  // Apply unified SOC snapshot to state
  const applySocSnapshot = useCallback((snapshot) => {
    if (!snapshot) return;
    if (snapshot.stats) setStats(snapshot.stats);
    if (Array.isArray(snapshot.logs)) setLogs(snapshot.logs);
    if (Array.isArray(snapshot.blocked_ips)) setBlockedIps(snapshot.blocked_ips);
    if (Array.isArray(snapshot.users)) {
      setAllCustomers(snapshot.users);
      // Immediately keep logged-in customer's account_status/balance synced if admin toggles freeze
      const activeUser = currentUserRef.current;
      if (activeUser && activeUser.role === "USER") {
        const match = snapshot.users.find((u) => u.id === activeUser.id);
        if (
          match &&
          (match.account_status !== activeUser.account_status ||
            Number(match.balance) !== Number(activeUser.balance))
        ) {
          const merged = { ...activeUser, ...match };
          setCurrentUser(merged);
          localStorage.setItem("svb_user", JSON.stringify(merged));
        }
      }
    }
    if (snapshot.network) setNetworkInfo(snapshot.network);
    setIsOnline(true);
  }, []);

  // Fetch user account & full transactions from /api/bank/account
  const syncUserAccount = useCallback(
    async (userId, { preserveSearch = false } = {}) => {
      if (!userId) return;
      try {
        const { res, data } = await apiFetch(`/bank/account?user_id=${userId}`);
        if (res.status === 403) return;
        if (res.status === 404) {
          localStorage.removeItem("svb_user");
          setCurrentUser(null);
          setTransactions([]);
          return;
        }
        if (res.ok && data?.user) {
          setCurrentUser(data.user);
          localStorage.setItem("svb_user", JSON.stringify(data.user));
          if (!preserveSearch || !searchActiveRef.current) {
            setTransactions(Array.isArray(data.transactions) ? data.transactions : []);
          }
        }
      } catch {
        setIsOnline(false);
      }
    },
    [apiFetch]
  );

  // Fetch live SOC snapshot
  const refreshSocLive = useCallback(async () => {
    try {
      const { res, data } = await apiFetch("/soc/live", { skipGlobalBlock: true });
      if (res.ok && data) {
        applySocSnapshot(data);
        return true;
      }
      return false;
    } catch {
      setIsOnline(false);
      setSocFeedMode("offline");
      return false;
    }
  }, [apiFetch, applySocSnapshot]);

  // Initial network info lookup
  useEffect(() => {
    fetch(`${API_BASE}/network-info`)
      .then((r) => (r.ok ? r.json() : null))
      .then((info) => {
        if (info) setNetworkInfo(info);
      })
      .catch(() => {});
  }, []);

  // Real-time SOC feed: EventSource (SSE) + fast 1-second polling fallback
  useEffect(() => {
    if (!canViewSoc || globalBlocked) return;

    let cancelled = false;
    let pollTimer = null;
    let es = null;

    const startPolling = () => {
      if (cancelled || pollTimer) return;
      setSocFeedMode("poll");
      pollTimer = setInterval(() => {
        if (!cancelled) refreshSocLive();
      }, 1000);
    };

    const stopPolling = () => {
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
    };

    // Instant initial snapshot (scheduled asynchronously for React effect hygiene)
    const initialTimer = setTimeout(() => {
      if (!cancelled) refreshSocLive();
    }, 0);

    // Try Server-Sent Events for sub-100ms real-time pushes
    const token = adminToken || localStorage.getItem("svb_admin_token") || "";
    const streamUrl = token
      ? `${API_BASE}/soc/stream?token=${encodeURIComponent(token)}`
      : `${API_BASE}/soc/stream`;

    if (typeof EventSource !== "undefined") {
      try {
        es = new EventSource(streamUrl);
        es.onopen = () => {
          if (!cancelled) {
            setSocFeedMode("sse");
            setIsOnline(true);
            stopPolling();
          }
        };
        es.onmessage = (event) => {
          if (cancelled || !event.data) return;
          try {
            const snapshot = JSON.parse(event.data);
            applySocSnapshot(snapshot);
            setSocFeedMode("sse");
          } catch {
            // ignore malformed heartbeat
          }
        };
        es.onerror = () => {
          if (!cancelled) {
            startPolling();
          }
        };
      } catch {
        startPolling();
      }
    } else {
      startPolling();
    }

    return () => {
      cancelled = true;
      clearTimeout(initialTimer);
      stopPolling();
      if (es) es.close();
    };
  }, [canViewSoc, adminToken, globalBlocked, applySocSnapshot, refreshSocLive]);

  // Customer account sync on mount & gentle live sync (so Admin Freeze reflects immediately)
  const currentUserId = currentUser?.id;
  const currentUserRole = currentUser?.role;
  useEffect(() => {
    if (!currentUserId || globalBlocked) return;
    const initialSync = setTimeout(() => {
      syncUserAccount(currentUserId, { preserveSearch: true });
    }, 0);

    if (currentUserRole !== "USER") {
      return () => clearTimeout(initialSync);
    }
    const syncTimer = setInterval(() => {
      if (!txSubmitting) {
        syncUserAccount(currentUserId, { preserveSearch: true });
      }
    }, 3000);
    return () => {
      clearTimeout(initialSync);
      clearInterval(syncTimer);
    };
  }, [currentUserId, currentUserRole, globalBlocked, txSubmitting, syncUserAccount]);

  // Re-check access status from full-screen 403 overlay
  const handleRecheckAccess = async () => {
    try {
      const { res } = await apiFetch("/data");
      if (res.ok) {
        setGlobalBlocked(null);
        if (currentUser?.id) syncUserAccount(currentUser.id);
        if (canViewSoc) refreshSocLive();
      }
    } catch {
      setIsOnline(false);
    }
  };

  // --- Auth Handlers ---
  const handleAuthSubmit = async (e) => {
    e.preventDefault();
    if (authSubmitting) return;
    setAuthError("");
    setAuthSubmitting(true);
    const endpoint = authMode === "login" ? "/auth/login" : "/auth/register";

    try {
      const { res, data } = await apiFetch(endpoint, {
        method: "POST",
        body: JSON.stringify(authForm),
      });

      if (res.status === 403) {
        setAuthError(data?.message || "Access Denied — IP Blocked by SafeVault WAF.");
        return;
      }
      if (!res.ok) {
        setAuthError(data?.message || `Authentication failed (${res.status}).`);
        return;
      }

      if (data.admin_token) {
        setAdminToken(data.admin_token);
        localStorage.setItem("svb_admin_token", data.admin_token);
      } else {
        setAdminToken("");
        localStorage.removeItem("svb_admin_token");
      }

      setCurrentUser(data.user);
      localStorage.setItem("svb_user", JSON.stringify(data.user));
      setBottomTab(data.user.role === "ADMIN" ? "defender" : "home");
      setTxNotice({ type: "", text: "" });
      await syncUserAccount(data.user.id);
      if (data.user.role === "ADMIN" || isLocalhostHost()) {
        refreshSocLive();
      }
    } catch (err) {
      setAuthError(`Cannot reach Flask (${err.message}). Ensure backend is running on port 5000.`);
    } finally {
      setAuthSubmitting(false);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem("svb_user");
    localStorage.removeItem("svb_admin_token");
    setAdminToken("");
    setCurrentUser(null);
    setTransactions([]);
    setSimResult(null);
    setTxNotice({ type: "", text: "" });
    setSearchQuery("");
    searchActiveRef.current = false;
    setAuthForm({ full_name: "", email: "", password: "", phone: "", address: "" });
  };

  // --- Zero-Delay Deposit / Withdraw ---
  const handleTransaction = async (txType) => {
    if (txSubmitting || !currentUser) return;
    setTxNotice({ type: "", text: "" });

    if (isAccountFrozen(currentUser)) {
      setTxNotice({
        type: "error",
        text: "Account is Frozen by SafeVault Admin. Deposits and withdrawals are disabled while your balance remains protected.",
      });
      return;
    }

    const numericAmount = Number(amount);
    if (!amount || Number.isNaN(numericAmount) || numericAmount <= 0) {
      setTxNotice({ type: "error", text: "Enter a valid amount greater than ₹0." });
      return;
    }

    setTxSubmitting(true);
    const endpoint = txType === "DEPOSIT" ? "/bank/deposit" : "/bank/withdraw";

    try {
      const { res, data } = await apiFetch(endpoint, {
        method: "POST",
        body: JSON.stringify({
          user_id: currentUser.id,
          amount: numericAmount,
          note: note.trim(),
        }),
      });

      if (res.status === 403) return;

      if (res.status === 423 || data?.account_frozen) {
        const updatedUser = {
          ...currentUser,
          account_status: "FROZEN",
          balance: data?.balance ?? currentUser.balance,
        };
        setCurrentUser(updatedUser);
        localStorage.setItem("svb_user", JSON.stringify(updatedUser));
        setTxNotice({
          type: "error",
          text: data?.message || "Your account is Frozen. Transactions are blocked.",
        });
        return;
      }

      if (!res.ok) {
        setTxNotice({ type: "error", text: data?.message || "Transaction failed." });
        return;
      }

      // 1. ZERO-DELAY immediate state update directly from POST response
      const updatedUser = data.user || {
        ...currentUser,
        balance: data.balance,
        account_status: data.account_status || data.status || currentUser.account_status,
      };
      setCurrentUser(updatedUser);
      localStorage.setItem("svb_user", JSON.stringify(updatedUser));
      if (Array.isArray(data.transactions)) {
        setTransactions(data.transactions);
        searchActiveRef.current = false;
        setSearchQuery("");
      }
      setTxNotice({
        type: "success",
        text: `${data.message} (${data.timestamp || "synced"})`,
      });
      setAmount("");
      setNote("");

      // 2. Instant background sync with /api/bank/account so UI & MySQL never drift
      syncUserAccount(currentUser.id);
      if (canViewSoc) refreshSocLive();
    } catch {
      setTxNotice({ type: "error", text: "Network error processing transaction." });
    } finally {
      setTxSubmitting(false);
    }
  };

  // --- Search Transactions ---
  const handleSearch = async (e) => {
    e.preventDefault();
    if (!currentUser) return;
    try {
      const trimmed = searchQuery.trim();
      const { res, data } = await apiFetch(
        `/bank/search?user_id=${currentUser.id}&q=${encodeURIComponent(trimmed)}`
      );
      if (res.status === 403) return;
      if (res.ok) {
        searchActiveRef.current = Boolean(trimmed);
        setTransactions(Array.isArray(data?.transactions) ? data.transactions : []);
        setBottomTab("transactions");
      }
    } catch (err) {
      console.error(err);
    }
  };

  // --- Built-in Attack Simulation Lab (Spoofed IP so host doesn't lock self out) ---
  const launchAttack = async (type) => {
    if (attackRunning) return;
    setAttackRunning(true);
    setSimResult(null);
    const spoofedIp = getRandomAttackerIp();
    const headers = {
      "Content-Type": "application/json",
      "X-Forwarded-For": spoofedIp,
    };

    try {
      if (type === "sqli") {
        const { data } = await apiFetch(
          `/bank/search?user_id=${currentUser?.id || 1}&q=${encodeURIComponent(
            "deposit' OR 1=1 --"
          )}`,
          { headers, skipGlobalBlock: true }
        );
        setSimResult(data);
      } else if (type === "xss") {
        const { data } = await apiFetch("/bank/transaction", {
          method: "POST",
          headers,
          skipGlobalBlock: true,
          body: JSON.stringify({
            user_id: currentUser?.id || 1,
            type: "DEPOSIT",
            amount: 100,
            note: "<script>alert('xss_attack')</script>",
          }),
        });
        setSimResult(data);
      } else if (type === "ddos") {
        let lastBlocked = null;
        for (let i = 0; i < 25; i++) {
          const { res, data } = await apiFetch("/data", {
            headers,
            skipGlobalBlock: true,
          });
          if (res.status === 403 || res.status === 429 || data?.blocked) {
            lastBlocked = data;
            break;
          }
        }
        setSimResult(
          lastBlocked || {
            ip: spoofedIp,
            threat_category: "Rate Limit / DDoS",
            reason: "Burst simulation completed.",
          }
        );
      }
    } catch {
      setSocNotice({ type: "error", text: "Attack simulation failed to reach backend." });
    } finally {
      setAttackRunning(false);
      if (canViewSoc) {
        await refreshSocLive();
        setAttackSubTab("blocked");
      }
    }
  };

  // --- One-Click Unblock IP ---
  const handleUnblockIp = async (ipAddress) => {
    setSocNotice({ type: "", text: "" });
    // Optimistic instant removal from UI
    const prevBlocked = blockedIps;
    setBlockedIps((curr) => curr.filter((item) => item.ip_address !== ipAddress));

    try {
      const { res, data } = await apiFetch("/admin/unblock", {
        method: "POST",
        skipGlobalBlock: true,
        body: JSON.stringify({ ip_address: ipAddress }),
      });
      if (!res.ok) {
        setBlockedIps(prevBlocked);
        setSocNotice({ type: "error", text: data?.message || `Failed to unblock ${ipAddress}.` });
        return;
      }
      if (Array.isArray(data?.blocked_ips)) setBlockedIps(data.blocked_ips);
      if (globalBlocked?.ip === ipAddress) setGlobalBlocked(null);
      if (simResult?.ip === ipAddress || simResult?.ip_address === ipAddress) setSimResult(null);
      setSocNotice({ type: "success", text: `Unblocked ${ipAddress} immediately.` });
      await refreshSocLive();
    } catch {
      setBlockedIps(prevBlocked);
      setIsOnline(false);
    }
  };

  // --- Manual Block IP ---
  const handleManualBlock = async (e) => {
    e.preventDefault();
    const targetIp = manualIp.trim();
    if (!targetIp || blockingManual) return;
    setSocNotice({ type: "", text: "" });
    setBlockingManual(true);

    try {
      const { res, data } = await apiFetch("/admin/block", {
        method: "POST",
        skipGlobalBlock: true,
        body: JSON.stringify({
          ip_address: targetIp,
          threat_type: manualCategory,
          reason: manualReason.trim() || `Manually blocked by SafeVault Admin (${manualCategory})`,
        }),
      });
      if (!res.ok) {
        setSocNotice({ type: "error", text: data?.message || "Invalid IP address." });
        return;
      }
      if (Array.isArray(data?.blocked_ips)) setBlockedIps(data.blocked_ips);
      setManualIp("");
      setManualReason("");
      setSocNotice({ type: "success", text: `Blocked ${targetIp} immediately.` });
      refreshSocLive();
    } catch {
      setSocNotice({ type: "error", text: "Failed to reach backend to block IP." });
    } finally {
      setBlockingManual(false);
    }
  };

  // --- Account Freeze / Activate Toggle ---
  const toggleCustomerStatus = async (userId, currentStatus) => {
    const nextStatus = String(currentStatus).toUpperCase() === "ACTIVE" ? "FROZEN" : "ACTIVE";
    setSocNotice({ type: "", text: "" });
    // Optimistic update
    const prevUsers = allCustomers;
    setAllCustomers((curr) =>
      curr.map((u) => (u.id === userId ? { ...u, account_status: nextStatus } : u))
    );

    try {
      const { res, data } = await apiFetch("/admin/users/status", {
        method: "POST",
        skipGlobalBlock: true,
        body: JSON.stringify({ user_id: userId, account_status: nextStatus }),
      });
      if (!res.ok) {
        setAllCustomers(prevUsers);
        setSocNotice({ type: "error", text: data?.message || "Failed to update account status." });
        return;
      }
      if (Array.isArray(data?.users)) setAllCustomers(data.users);
      setSocNotice({
        type: "success",
        text: `Customer account #${userId} set to ${normalizeStatusLabel(nextStatus)}.`,
      });
      refreshSocLive();
    } catch {
      setAllCustomers(prevUsers);
      setIsOnline(false);
    }
  };

  const handleCopyLanUrl = async () => {
    try {
      await navigator.clipboard.writeText(networkInfo.frontend_url);
      setCopiedUrl(true);
      setTimeout(() => setCopiedUrl(false), 1800);
    } catch {
      // clipboard API fallback ignored
    }
  };

  const renderThemeSwitcher = () => (
    <div className="theme-switcher" role="group" aria-label="Theme selector">
      {["dark", "light", "pastel"].map((mode) => (
        <button
          key={mode}
          type="button"
          className={theme === mode ? "active" : ""}
          onClick={() => setTheme(mode)}
        >
          {mode.charAt(0).toUpperCase() + mode.slice(1)}
        </button>
      ))}
    </div>
  );

  // ==================== FULL-SCREEN 403 ACCESS DENIED OVERLAY ====================
  if (globalBlocked) {
    return (
      <div className="waf-block-overlay" role="alertdialog" aria-modal="true">
        <div className="waf-block-card">
          <div className="waf-block-icon" aria-hidden="true">
            🛡️
          </div>
          <span className="waf-block-code">HTTP 403 FORBIDDEN</span>
          <h1>Access Denied — IP Blocked by SafeVault WAF</h1>
          <p className="waf-block-subtitle">
            Suspicious activity was detected from your IP address. Access to SafeVault Digital Bank
            has been suspended immediately to protect customer accounts.
          </p>

          <div className="waf-block-details">
            <div className="waf-detail-row">
              <span>Blocked IP Address</span>
              <strong className="mono">{globalBlocked.ip}</strong>
            </div>
            <div className="waf-detail-row">
              <span>Threat Category</span>
              <span className={getThreatBadgeClass(globalBlocked.threat_category)}>
                {globalBlocked.threat_category}
              </span>
            </div>
            <div className="waf-detail-row">
              <span>Detected Reason</span>
              <strong>{globalBlocked.reason}</strong>
            </div>
            <div className="waf-detail-row">
              <span>Blocked Timestamp</span>
              <strong className="mono">{globalBlocked.timestamp}</strong>
            </div>
          </div>

          <div className="waf-block-actions">
            <button type="button" className="waf-btn-primary" onClick={handleRecheckAccess}>
              Re-check Access Status
            </button>
            {(currentUser?.role === "ADMIN" || isLocalhostHost()) && (
              <button
                type="button"
                className="waf-btn-secondary"
                onClick={() => handleUnblockIp(globalBlocked.ip)}
              >
                Admin Unlock ({globalBlocked.ip})
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }

  // ==================== LOGIN & REGISTER SCREEN ====================
  if (!currentUser) {
    return (
      <div className="auth-wrapper">
        <div className="auth-card">
          <div className="auth-brand">
            <div className="auth-brand-left">
              <span className="brand-logo">SVB</span>
              <div>
                <h1>SafeVault Digital Bank</h1>
                <p className="subtitle">Cyber Security Defender WAF</p>
              </div>
            </div>
            {renderThemeSwitcher()}
          </div>

          <div className="auth-tabs">
            <button
              type="button"
              className={authMode === "login" ? "active" : ""}
              onClick={() => {
                setAuthMode("login");
                setAuthError("");
              }}
            >
              Login
            </button>
            <button
              type="button"
              className={authMode === "register" ? "active" : ""}
              onClick={() => {
                setAuthMode("register");
                setAuthError("");
              }}
            >
              Register
            </button>
          </div>

          <form onSubmit={handleAuthSubmit} className="auth-form">
            {authMode === "register" && (
              <>
                <input
                  type="text"
                  placeholder="Full Name"
                  required
                  value={authForm.full_name}
                  onChange={(e) => setAuthForm({ ...authForm, full_name: e.target.value })}
                />
                <input
                  type="text"
                  placeholder="Phone Number"
                  value={authForm.phone}
                  onChange={(e) => setAuthForm({ ...authForm, phone: e.target.value })}
                />
                <input
                  type="text"
                  placeholder="Residential Address"
                  value={authForm.address}
                  onChange={(e) => setAuthForm({ ...authForm, address: e.target.value })}
                />
              </>
            )}

            <input
              type="email"
              placeholder="Email Address"
              required
              value={authForm.email}
              onChange={(e) => setAuthForm({ ...authForm, email: e.target.value })}
            />
            <input
              type="password"
              placeholder="Password"
              required
              value={authForm.password}
              onChange={(e) => setAuthForm({ ...authForm, password: e.target.value })}
            />

            {authError && <p className="auth-error">{authError}</p>}

            <button type="submit" className="auth-submit-btn" disabled={authSubmitting}>
              {authSubmitting
                ? "Verifying..."
                : authMode === "login"
                ? "Sign In to SafeVault"
                : "Create Bank Account"}
            </button>
          </form>

          {authMode === "login" && (
            <div className="demo-creds">
              <p>Quick Demo Credentials:</p>
              <div className="demo-cred-btns">
                <button
                  type="button"
                  onClick={() =>
                    setAuthForm({ ...authForm, email: "anusha@safevault.com", password: "anusha123" })
                  }
                >
                  Customer Login
                </button>
                <button
                  type="button"
                  onClick={() =>
                    setAuthForm({ ...authForm, email: "admin@safevault.com", password: "admin123" })
                  }
                >
                  Bank Admin Login
                </button>
              </div>
            </div>
          )}

          <p className="auth-api-hint mono">API Target: {API_BASE}</p>
        </div>
      </div>
    );
  }

  // Build chart data from server threat_breakdown (fallback to logs)
  const chartData =
    Array.isArray(stats.threat_breakdown) && stats.threat_breakdown.length > 0
      ? stats.threat_breakdown
      : Object.entries(
          logs.reduce((acc, log) => {
            if (
              log.status === "BLOCKED" &&
              log.threat_type !== "Blocked IP" &&
              log.threat_type !== "Normal Traffic"
            ) {
              acc[log.threat_type] = (acc[log.threat_type] || 0) + 1;
            }
            return acc;
          }, {})
        ).map(([name, count]) => ({ name, count }));

  const chartColors =
    theme === "pastel"
      ? {
          grid: "#dfd3f6",
          axis: "#6d5f85",
          tipBg: "#fffdfe",
          tipBorder: "#c4b5fd",
          tipText: "#312347",
          bar: "#8b5cf6",
        }
      : theme === "light"
      ? {
          grid: "#cbd5e1",
          axis: "#475569",
          tipBg: "#ffffff",
          tipBorder: "#cbd5e1",
          tipText: "#0f172a",
          bar: "#dc2626",
        }
      : {
          grid: "#1e293b",
          axis: "#94a3b8",
          tipBg: "#0f172a",
          tipBorder: "#334155",
          tipText: "#f8fafc",
          bar: "#ef4444",
        };

  const userFrozen = isAccountFrozen(currentUser);
  const statusLabel = normalizeStatusLabel(currentUser.account_status);

  return (
    <div className="app-shell">
      {/* UPPER NAVBAR */}
      <header className="upper-navbar">
        <div className="nav-left" onClick={() => setBottomTab("home")}>
          <span className="brand-logo">SVB</span>
          <div>
            <span className="nav-brand-name">SafeVault Bank</span>
            <span className={`nav-waf-sub ${isOnline ? "online" : "offline"}`}>
              {isOnline ? "WAF Shield Online" : "Backend Offline"}
            </span>
          </div>
        </div>

        <form onSubmit={handleSearch} className="nav-search">
          <input
            type="text"
            placeholder="Search transactions by note or type..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          <button type="submit">Search</button>
        </form>

        <div className="nav-right">
          {renderThemeSwitcher()}
          <span
            className={`status-badge ${
              currentUser.role === "ADMIN"
                ? "badge-admin"
                : userFrozen
                ? "badge-frozen"
                : "badge-active"
            }`}
          >
            {currentUser.role === "ADMIN" ? "Admin" : statusLabel}
          </span>
          <button
            type="button"
            className="profile-icon-btn"
            title="Profile"
            onClick={() => setBottomTab("profile")}
          >
            {currentUser.full_name.charAt(0).toUpperCase()}
          </button>
          <button type="button" className="logout-btn" onClick={handleLogout}>
            Logout
          </button>
        </div>
      </header>

      <main className="main-content">
        {/* INLINE SIMULATION RESULT BANNER */}
        {simResult && (
          <div className="sim-result-banner">
            <div>
              <span className="lockout-tag">SIMULATION COMPLETE • ATTACKER BLOCKED</span>
              <h3>
                IP <span className="mono">{simResult.ip || simResult.ip_address}</span> blocked (
                {simResult.threat_category || simResult.threat})
              </h3>
              <p>{simResult.reason || simResult.message}</p>
            </div>
            <div className="sim-result-actions">
              <button
                type="button"
                className="defender-jump-btn"
                onClick={() => {
                  setBottomTab("defender");
                  setSimResult(null);
                }}
              >
                Open SOC Feed →
              </button>
              <button
                type="button"
                className="reset-btn"
                onClick={() => setSimResult(null)}
              >
                Dismiss
              </button>
            </div>
          </div>
        )}

        {/* TAB 1: HOME (BANKING DASHBOARD) */}
        {bottomTab === "home" && (
          <div className="tab-section">
            {userFrozen && (
              <div className="frozen-warning" role="alert">
                <strong>⚠️ Account Frozen:</strong> Your bank account is currently{" "}
                <strong>Frozen</strong> by SafeVault Admin. Deposits and withdrawals are temporarily
                disabled while your existing balance (₹
                {Number(currentUser.balance).toLocaleString("en-IN", { minimumFractionDigits: 2 })}
                ) remains safe and intact.
              </div>
            )}

            <div className="home-top-grid">
              <section className="panel balance-card">
                <div className="balance-header-row">
                  <span className="account-label">
                    {currentUser.role === "ADMIN"
                      ? "BANK ADMINISTRATOR PORTAL"
                      : `SAVINGS A/C • ${currentUser.account_number}`}
                  </span>
                  <span className="live-clock">
                    {currentTime.toLocaleDateString("en-IN")} •{" "}
                    {currentTime.toLocaleTimeString("en-IN")}
                  </span>
                </div>

                <h2 className="account-holder">Welcome, {currentUser.full_name}</h2>

                {currentUser.role === "USER" ? (
                  <>
                    <div className="balance-amount">
                      ₹
                      {Number(currentUser.balance).toLocaleString("en-IN", {
                        minimumFractionDigits: 2,
                      })}
                    </div>
                    <p className="balance-sub">
                      Account Status:{" "}
                      <span
                        className={`status-badge ${userFrozen ? "badge-frozen" : "badge-active"}`}
                      >
                        {statusLabel}
                      </span>
                    </p>
                  </>
                ) : (
                  <p className="balance-sub">
                    Admin Mode: Monitor live LAN attacks, block/unblock IPs, and freeze or activate
                    customer accounts in the <strong>Defender</strong> tab.
                  </p>
                )}
              </section>

              {currentUser.role === "USER" && (
                <section className="panel">
                  <h2>Quick Deposit & Withdraw</h2>
                  <div className="tx-form">
                    <div className="form-row">
                      <input
                        type="number"
                        min="1"
                        step="0.01"
                        placeholder="Amount (₹)"
                        value={amount}
                        disabled={userFrozen || txSubmitting}
                        onChange={(e) => setAmount(e.target.value)}
                        className="bank-input"
                      />
                      <input
                        type="text"
                        placeholder="Transaction Note (e.g., Rent, Salary)"
                        value={note}
                        disabled={userFrozen || txSubmitting}
                        onChange={(e) => setNote(e.target.value)}
                        className="bank-input"
                      />
                    </div>
                    <div className="tx-btn-row">
                      <button
                        type="button"
                        className="deposit-btn"
                        disabled={userFrozen || txSubmitting}
                        onClick={() => handleTransaction("DEPOSIT")}
                      >
                        {txSubmitting ? "Syncing..." : "+ Deposit Money"}
                      </button>
                      <button
                        type="button"
                        className="withdraw-btn"
                        disabled={userFrozen || txSubmitting}
                        onClick={() => handleTransaction("WITHDRAW")}
                      >
                        {txSubmitting ? "Syncing..." : "- Withdraw Money"}
                      </button>
                    </div>
                    {txNotice.text && (
                      <p className={`bank-notice ${txNotice.type}`}>{txNotice.text}</p>
                    )}
                  </div>
                </section>
              )}
            </div>

            {currentUser.role === "USER" && (
              <section className="panel">
                <div className="tx-header">
                  <h2>Recent Transactions (Real-Time MySQL Sync)</h2>
                  <button
                    type="button"
                    className="reset-btn"
                    onClick={() => syncUserAccount(currentUser.id)}
                  >
                    Sync Now
                  </button>
                </div>
                <div className="table-wrapper">
                  <table className="traffic-table">
                    <thead>
                      <tr>
                        <th>Date & Time</th>
                        <th>Type</th>
                        <th>Note</th>
                        <th>Amount</th>
                        <th>Balance After</th>
                      </tr>
                    </thead>
                    <tbody>
                      {transactions.length === 0 ? (
                        <tr>
                          <td colSpan="5" className="empty-state">
                            No transactions recorded yet.
                          </td>
                        </tr>
                      ) : (
                        transactions.slice(0, 8).map((tx) => (
                          <tr key={tx.id}>
                            <td className="mono">{tx.created_at}</td>
                            <td>
                              <span
                                className={`status-badge ${
                                  tx.tx_type === "DEPOSIT" ? "badge-active" : "badge-blocked"
                                }`}
                              >
                                {tx.tx_type}
                              </span>
                            </td>
                            <td>{tx.note}</td>
                            <td className="mono">
                              {tx.tx_type === "DEPOSIT" ? "+" : "-"}₹
                              {Number(tx.amount).toLocaleString("en-IN", {
                                minimumFractionDigits: 2,
                              })}
                            </td>
                            <td className="mono">
                              ₹
                              {Number(tx.balance_after).toLocaleString("en-IN", {
                                minimumFractionDigits: 2,
                              })}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </div>
        )}

        {/* TAB 2: FULL TRANSACTIONS */}
        {bottomTab === "transactions" && (
          <section className="panel">
            <div className="tx-header">
              <h2>Full Account Statement ({transactions.length})</h2>
              <div className="header-btn-group">
                {searchQuery && (
                  <button
                    type="button"
                    className="reset-btn"
                    onClick={() => {
                      setSearchQuery("");
                      searchActiveRef.current = false;
                      syncUserAccount(currentUser.id);
                    }}
                  >
                    Clear Filter ({searchQuery})
                  </button>
                )}
                <button
                  type="button"
                  className="reset-btn"
                  onClick={() => syncUserAccount(currentUser.id)}
                >
                  Refresh Statement
                </button>
              </div>
            </div>
            <div className="table-wrapper">
              <table className="traffic-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Date & Time</th>
                    <th>Transaction Type</th>
                    <th>Description</th>
                    <th>Amount</th>
                    <th>Closing Balance</th>
                  </tr>
                </thead>
                <tbody>
                  {transactions.length === 0 ? (
                    <tr>
                      <td colSpan="6" className="empty-state">
                        No matching transactions found.
                      </td>
                    </tr>
                  ) : (
                    transactions.map((tx) => (
                      <tr key={tx.id}>
                        <td className="mono">#{tx.id}</td>
                        <td className="mono">{tx.created_at}</td>
                        <td>
                          <span
                            className={`status-badge ${
                              tx.tx_type === "DEPOSIT" ? "badge-active" : "badge-blocked"
                            }`}
                          >
                            {tx.tx_type}
                          </span>
                        </td>
                        <td>{tx.note}</td>
                        <td className="mono">
                          {tx.tx_type === "DEPOSIT" ? "+" : "-"}₹
                          {Number(tx.amount).toLocaleString("en-IN", { minimumFractionDigits: 2 })}
                        </td>
                        <td className="mono">
                          ₹
                          {Number(tx.balance_after).toLocaleString("en-IN", {
                            minimumFractionDigits: 2,
                          })}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* TAB 3: ATTACK SIMULATION LAB */}
        {bottomTab === "attack" && (
          <div className="tab-section">
            <div className="sub-tab-bar">
              <button
                type="button"
                className={attackSubTab === "launch" ? "active" : ""}
                onClick={() => setAttackSubTab("launch")}
              >
                1. Attack Simulation Lab
              </button>
              <button
                type="button"
                className={attackSubTab === "blocked" ? "active" : ""}
                onClick={() => {
                  setAttackSubTab("blocked");
                  if (canViewSoc) refreshSocLive();
                }}
              >
                2. Blocked IPs & Unblock ({blockedIps.length})
              </button>
            </div>

            {attackSubTab === "launch" && (
              <>
                <section className="panel">
                  <h2>Attack Simulation Lab (Spoofed External IP Demo)</h2>
                  <p className="panel-subtitle">
                    These lab buttons send attacks with spoofed external IPs so you can demonstrate
                    instant WAF blocking without locking out your presenter browser. Real attacks
                    from friends on the same Wi-Fi/Hotspot block their actual LAN IP immediately!
                  </p>
                  <div className="attack-cards-grid">
                    <div className="attack-option-card">
                      <div>
                        <span className="cat-badge cat-sqli">SQL Injection</span>
                        <h3>SQL Injection (SQLi)</h3>
                        <p>
                          Injects <code>' OR 1=1 --</code> into the transaction search route to
                          trigger instant WAF blocking and AI threat classification.
                        </p>
                      </div>
                      <button
                        type="button"
                        className="sim-btn sqli"
                        disabled={attackRunning}
                        onClick={() => launchAttack("sqli")}
                      >
                        {attackRunning ? "Running..." : "Launch SQL Injection Attack"}
                      </button>
                    </div>

                    <div className="attack-option-card">
                      <div>
                        <span className="cat-badge cat-xss">XSS</span>
                        <h3>Cross-Site Scripting (XSS)</h3>
                        <p>
                          Submits a malicious <code>{"<script>"}</code> payload inside a banking
                          deposit note to test payload inspection.
                        </p>
                      </div>
                      <button
                        type="button"
                        className="sim-btn xss"
                        disabled={attackRunning}
                        onClick={() => launchAttack("xss")}
                      >
                        {attackRunning ? "Running..." : "Launch XSS Payload Attack"}
                      </button>
                    </div>

                    <div className="attack-option-card">
                      <div>
                        <span className="cat-badge cat-ddos">Rate Limit / DDoS</span>
                        <h3>DDoS Burst Flood</h3>
                        <p>
                          Sends 25 rapid requests within 10 seconds to trip the rolling rate limiter
                          (&gt;20 reqs/10s) and quarantine the attacker IP.
                        </p>
                      </div>
                      <button
                        type="button"
                        className="sim-btn burst"
                        disabled={attackRunning}
                        onClick={() => launchAttack("ddos")}
                      >
                        {attackRunning ? "Running..." : "Launch DDoS Burst Flood"}
                      </button>
                    </div>
                  </div>
                </section>

                <section className="panel lan-tip-card">
                  <h3>Live Multi-Device (LAN) Attack Test</h3>
                  <p className="panel-subtitle">
                    Have friends on the same Wi-Fi/Hotspot open{" "}
                    <code className="mono">{networkInfo.frontend_url}</code> or run:
                  </p>
                  <pre className="ai-text mono">
                    {`py backend/attack_sim.py all ${networkInfo.backend_url} --no-spoof`}
                  </pre>
                </section>
              </>
            )}

            {attackSubTab === "blocked" && (
              <section className="panel">
                <h2>Blocked Attacker IPs & Unblock Control ({blockedIps.length})</h2>
                {!canViewSoc ? (
                  <p className="empty-state">
                    Log in as SafeVault Admin on the host PC to view and unblock blocked IPs.
                  </p>
                ) : blockedIps.length === 0 ? (
                  <p className="empty-state">No attacker IPs are currently blocked.</p>
                ) : (
                  <div className="blocked-list">
                    {blockedIps.map((item) => (
                      <div key={item.id} className="blocked-card">
                        <div className="blocked-top">
                          <div className="blocked-meta">
                            <span className="ip-badge">{item.ip_address}</span>
                            <span className={getThreatBadgeClass(item.threat_type)}>
                              {item.threat_type}
                            </span>
                            <span className="timestamp">Blocked at {item.blocked_at}</span>
                          </div>
                          <button
                            type="button"
                            className="unblock-btn"
                            onClick={() => handleUnblockIp(item.ip_address)}
                          >
                            Unblock
                          </button>
                        </div>
                        <p className="ban-reason">
                          <strong>Reason:</strong> {item.reason}
                        </p>
                        <div className="ai-box">
                          <span className="ai-tag">Gemini AI Threat Report</span>
                          <pre className="ai-text">{item.ai_analysis}</pre>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}
          </div>
        )}

        {/* TAB 4: REAL-TIME SOC DEFENDER & ADMIN CONTROL */}
        {bottomTab === "defender" && (
          <div className="tab-section">
            {!canViewSoc ? (
              <section className="panel">
                <h2>SOC Defender Console</h2>
                <p className="empty-state">
                  This live security console is restricted to the SafeVault Security Administrator.
                </p>
              </section>
            ) : (
              <>
                {/* Live Feed Header & LAN URL Bar */}
                <section className="panel soc-live-bar">
                  <div className="soc-live-left">
                    <span
                      className={`live-pill ${
                        socFeedMode === "sse"
                          ? "mode-sse"
                          : socFeedMode === "poll"
                          ? "mode-poll"
                          : "mode-offline"
                      }`}
                    >
                      <span className="live-dot" />
                      {socFeedMode === "sse"
                        ? "LIVE • Real-Time SSE"
                        : socFeedMode === "poll"
                        ? "LIVE • 1s Auto-Sync"
                        : socFeedMode === "offline"
                        ? "OFFLINE"
                        : "CONNECTING..."}
                    </span>
                    <span className="lan-share-text">
                      Friends LAN URL: <strong className="mono">{networkInfo.frontend_url}</strong>
                    </span>
                  </div>
                  <div className="header-btn-group">
                    <button type="button" className="reset-btn" onClick={handleCopyLanUrl}>
                      {copiedUrl ? "Copied!" : "Copy LAN URL"}
                    </button>
                    <button type="button" className="reset-btn" onClick={refreshSocLive}>
                      Sync Now
                    </button>
                  </div>
                </section>

                {socNotice.text && (
                  <div className={`bank-notice ${socNotice.type}`}>{socNotice.text}</div>
                )}

                {/* KPI CARDS */}
                <section className="kpi-grid">
                  <div className="kpi-card">
                    <span className="kpi-label">Total Inspected Requests</span>
                    <span className="kpi-value">{stats.total_requests}</span>
                  </div>
                  <div className="kpi-card allowed">
                    <span className="kpi-label">Normal Traffic (Allowed)</span>
                    <span className="kpi-value">{stats.allowed_requests}</span>
                  </div>
                  <div className="kpi-card blocked">
                    <span className="kpi-label">Blocked Attacks</span>
                    <span className="kpi-value">{stats.blocked_requests}</span>
                  </div>
                  <div className="kpi-card warning">
                    <span className="kpi-label">Active Blocked IPs</span>
                    <span className="kpi-value">{stats.active_bans}</span>
                  </div>
                </section>

                {/* MANUAL BLOCK IP CONTROL */}
                <section className="panel">
                  <h2>Manual IP Block Control</h2>
                  <form className="manual-block-form" onSubmit={handleManualBlock}>
                    <input
                      type="text"
                      className="bank-input mono"
                      placeholder="IP Address (e.g., 192.168.1.45)"
                      required
                      value={manualIp}
                      onChange={(e) => setManualIp(e.target.value)}
                    />
                    <select
                      className="bank-input"
                      value={manualCategory}
                      onChange={(e) => setManualCategory(e.target.value)}
                    >
                      <option value="Manual Block">Manual Block</option>
                      <option value="SQL Injection">SQL Injection</option>
                      <option value="XSS">XSS</option>
                      <option value="Rate Limit / DDoS">Rate Limit / DDoS</option>
                      <option value="Directory Traversal">Directory Traversal</option>
                    </select>
                    <input
                      type="text"
                      className="bank-input"
                      placeholder="Optional reason..."
                      value={manualReason}
                      onChange={(e) => setManualReason(e.target.value)}
                    />
                    <button type="submit" className="withdraw-btn" disabled={blockingManual}>
                      {blockingManual ? "Blocking..." : "Block IP"}
                    </button>
                  </form>
                </section>

                {/* ADMIN CUSTOMER ACCOUNT FREEZE / ACTIVATE */}
                {currentUser.role === "ADMIN" && (
                  <section className="panel">
                    <h2>Customer Account Control (Active / Frozen)</h2>
                    <div className="table-wrapper">
                      <table className="traffic-table">
                        <thead>
                          <tr>
                            <th>Customer Name</th>
                            <th>Account Number</th>
                            <th>Email</th>
                            <th>Current Balance</th>
                            <th>Status</th>
                            <th>Security Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {allCustomers.map((cust) => {
                            const frozen = String(cust.account_status).toUpperCase() !== "ACTIVE";
                            return (
                              <tr key={cust.id}>
                                <td>{cust.full_name}</td>
                                <td className="mono">{cust.account_number}</td>
                                <td>{cust.email}</td>
                                <td className="mono">
                                  ₹
                                  {Number(cust.balance).toLocaleString("en-IN", {
                                    minimumFractionDigits: 2,
                                  })}
                                </td>
                                <td>
                                  <span
                                    className={`status-badge ${
                                      frozen ? "badge-frozen" : "badge-active"
                                    }`}
                                  >
                                    {frozen ? "Frozen" : "Active"}
                                  </span>
                                </td>
                                <td>
                                  <button
                                    type="button"
                                    className={frozen ? "deposit-btn action-sm" : "withdraw-btn action-sm"}
                                    onClick={() => toggleCustomerStatus(cust.id, cust.account_status)}
                                  >
                                    {frozen ? "Activate Account" : "Freeze Account"}
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </section>
                )}

                {/* ATTACK DISTRIBUTION CHART */}
                <section className="chart-panel">
                  <h2>Attack Distribution by Category (Live Telemetry)</h2>
                  {chartData.length === 0 ? (
                    <p className="empty-state">No attack categories recorded yet.</p>
                  ) : (
                    <div style={{ width: "100%", height: 220 }}>
                      <ResponsiveContainer>
                        <BarChart data={chartData}>
                          <CartesianGrid strokeDasharray="3 3" stroke={chartColors.grid} />
                          <XAxis dataKey="name" stroke={chartColors.axis} fontSize={12} />
                          <YAxis
                            stroke={chartColors.axis}
                            fontSize={12}
                            allowDecimals={false}
                          />
                          <Tooltip
                            contentStyle={{
                              backgroundColor: chartColors.tipBg,
                              border: `1px solid ${chartColors.tipBorder}`,
                              color: chartColors.tipText,
                              borderRadius: 8,
                            }}
                          />
                          <Bar dataKey="count" fill={chartColors.bar} radius={[6, 6, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </section>

                {/* BLOCKED IPS & GEMINI AI REPORTS */}
                <section className="panel">
                  <h2>Blocked IPs & Gemini AI Threat Reports ({blockedIps.length})</h2>
                  {blockedIps.length === 0 ? (
                    <p className="empty-state">No attacker IPs are currently blocked.</p>
                  ) : (
                    <div className="blocked-list">
                      {blockedIps.map((item) => (
                        <div key={item.id} className="blocked-card">
                          <div className="blocked-top">
                            <div className="blocked-meta">
                              <span className="ip-badge">{item.ip_address}</span>
                              <span className={getThreatBadgeClass(item.threat_type)}>
                                {item.threat_type}
                              </span>
                              <span className="timestamp">Blocked at {item.blocked_at}</span>
                            </div>
                            <button
                              type="button"
                              className="unblock-btn"
                              onClick={() => handleUnblockIp(item.ip_address)}
                            >
                              Unblock
                            </button>
                          </div>
                          <p className="ban-reason">
                            <strong>Reason:</strong> {item.reason}
                          </p>
                          <div className="ai-box">
                            <span className="ai-tag">Gemini AI Threat Report</span>
                            <pre className="ai-text">{item.ai_analysis}</pre>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </section>

                {/* LIVE TRAFFIC LOGS TABLE */}
                <section className="panel">
                  <h2>Live Firewall Traffic Feed ({logs.length} recent events)</h2>
                  <div className="table-wrapper">
                    <table className="traffic-table">
                      <thead>
                        <tr>
                          <th>Time</th>
                          <th>Source IP</th>
                          <th>Method & Route</th>
                          <th>Category</th>
                          <th>Decision</th>
                        </tr>
                      </thead>
                      <tbody>
                        {logs.length === 0 ? (
                          <tr>
                            <td colSpan="5" className="empty-state">
                              Waiting for incoming traffic...
                            </td>
                          </tr>
                        ) : (
                          logs.map((log) => (
                            <tr key={log.id}>
                              <td className="mono">{log.timestamp}</td>
                              <td className="mono">{log.ip_address}</td>
                              <td className="mono">
                                <strong>{log.method}</strong> {log.endpoint}
                              </td>
                              <td>
                                <span className={getThreatBadgeClass(log.threat_type)}>
                                  {log.threat_type}
                                </span>
                              </td>
                              <td>
                                <span
                                  className={`status-badge ${
                                    log.status === "BLOCKED" ? "badge-blocked" : "badge-active"
                                  }`}
                                >
                                  {log.status === "BLOCKED" ? "Blocked" : "Allowed"}
                                </span>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </section>
              </>
            )}
          </div>
        )}

        {/* TAB 5: PROFILE */}
        {bottomTab === "profile" && (
          <section className="panel profile-panel">
            <div className="profile-header">
              <div className="profile-avatar-lg">
                {currentUser.full_name.charAt(0).toUpperCase()}
              </div>
              <div>
                <h2>{currentUser.full_name}</h2>
                <p className="subtitle">
                  {currentUser.role === "ADMIN"
                    ? "System & Security Administrator"
                    : "Verified SafeVault Customer"}
                </p>
              </div>
            </div>

            <div className="profile-details-grid">
              <div className="detail-item">
                <span>Account Number</span>
                <strong className="mono">{currentUser.account_number}</strong>
              </div>
              <div className="detail-item">
                <span>Account Status</span>
                <span
                  className={`status-badge ${userFrozen ? "badge-frozen" : "badge-active"}`}
                >
                  {currentUser.role === "ADMIN" ? "Admin" : statusLabel}
                </span>
              </div>
              <div className="detail-item">
                <span>Email Address</span>
                <strong>{currentUser.email}</strong>
              </div>
              <div className="detail-item">
                <span>Phone Number</span>
                <strong>{currentUser.phone || "Not Provided"}</strong>
              </div>
              <div className="detail-item">
                <span>Residential Address</span>
                <strong>{currentUser.address || "Not Provided"}</strong>
              </div>
              <div className="detail-item">
                <span>Account Opened On</span>
                <strong className="mono">{currentUser.created_at}</strong>
              </div>
            </div>

            <button type="button" className="logout-btn-lg" onClick={handleLogout}>
              Sign Out of SafeVault Bank
            </button>
          </section>
        )}
      </main>

      {/* BOTTOM NAVIGATION BAR */}
      <nav className="bottom-navbar">
        <button
          type="button"
          className={bottomTab === "home" ? "active" : ""}
          onClick={() => setBottomTab("home")}
        >
          <span>Home</span>
        </button>
        <button
          type="button"
          className={bottomTab === "transactions" ? "active" : ""}
          onClick={() => setBottomTab("transactions")}
        >
          <span>Transactions</span>
        </button>
        <button
          type="button"
          className={bottomTab === "attack" ? "active" : ""}
          onClick={() => setBottomTab("attack")}
        >
          <span>Attack Lab</span>
        </button>
        <button
          type="button"
          className={bottomTab === "defender" ? "active" : ""}
          onClick={() => setBottomTab("defender")}
        >
          <span>
            Defender {canViewSoc && stats.active_bans > 0 ? `(${stats.active_bans})` : ""}
          </span>
        </button>
        <button
          type="button"
          className={bottomTab === "profile" ? "active" : ""}
          onClick={() => setBottomTab("profile")}
        >
          <span>Profile</span>
        </button>
      </nav>
    </div>
  );
}

export default App;
