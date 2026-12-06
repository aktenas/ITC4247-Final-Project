// Tracks the form mode (true = Register, false = Login) and the logged-in user
let isRegisterMode = false;
let currentUser = null;

const authSection = document.getElementById("auth-section");
const dashboardSection = document.getElementById("dashboard-section");
const authTitle = document.getElementById("auth-title");
const roleGroup = document.getElementById("role-group");
const authSubmitBtn = document.getElementById("auth-submit-btn");
const toggleText = document.getElementById("toggle-text");
const toggleAuthBtn = document.getElementById("toggle-auth-btn");
const authError = document.getElementById("auth-error");

// Turns an API error response into one readable message
function formatApiError(data, fallback) {
  if (!data || !data.detail) return fallback;
  if (typeof data.detail === "string") return data.detail;
  if (Array.isArray(data.detail)) {
    return data.detail
      .map((item) => {
        const field = Array.isArray(item.loc) ? item.loc[item.loc.length - 1] : "";
        return field ? `${field}: ${item.msg}` : item.msg;
      })
      .join(" | ");
  }
  return JSON.stringify(data.detail);
}

// Update browser URL bar without reloading the page
function navigateTo(path, replace = false) {
  if (window.location.pathname !== path) {
    if (replace) {
      window.history.replaceState({}, "", path);
    } else {
      window.history.pushState({}, "", path);
    }
  }
}

// Switches the form between Login and Register mode
function setAuthMode(registerMode, updateUrl = true) {
  isRegisterMode = registerMode;
  authError.textContent = "";
  authSection.classList.remove("hidden");
  dashboardSection.classList.add("hidden");

  if (isRegisterMode) {
    authTitle.textContent = "Create Account";
    roleGroup.classList.remove("hidden");
    authSubmitBtn.textContent = "Register";
    toggleText.textContent = "Already have an account?";
    toggleAuthBtn.textContent = "Login";
    if (updateUrl) navigateTo("/register");
  } else {
    authTitle.textContent = "Sign In";
    roleGroup.classList.add("hidden");
    authSubmitBtn.textContent = "Login";
    toggleText.textContent = "Don't have an account?";
    toggleAuthBtn.textContent = "Register";
    if (updateUrl) navigateTo("/login");
  }
}

// Toggle between /login and /register
toggleAuthBtn.addEventListener("click", () => {
  setAuthMode(!isRegisterMode, true);
});

// Handle Login or Register form submission
document.getElementById("auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  authError.textContent = "";

  const username = document.getElementById("username").value.trim();
  const password = document.getElementById("password").value;
  const role = document.getElementById("role").value;

  try {
    // Register first (register mode only), then log in with the same credentials
    if (isRegisterMode) {
      const regRes = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password, role }),
      });
      const regData = await regRes.json();
      if (!regRes.ok) {
        throw new Error(formatApiError(regData, "Registration failed"));
      }
    }

    const loginRes = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const loginData = await loginRes.json();
    if (!loginRes.ok) {
      throw new Error(formatApiError(loginData, "Login failed"));
    }

    // Save the JWT so later requests can send it
    localStorage.setItem("token", loginData.access_token);
    await syncRoute();
  } catch (err) {
    authError.textContent = err.message || "Invalid input";
  }
});

// Render rows into the expense table
function renderExpenses(expenses) {
  const tbody = document.getElementById("expenses-tbody");
  tbody.innerHTML = "";
  // Owner column and action buttons are only shown to managers
  const isManager = currentUser.role === "manager";

  expenses.forEach((exp) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><a href="/expenses/${exp.id}" onclick="event.preventDefault(); openExpenseById(${exp.id});">#${exp.id}</a></td>
      ${isManager ? `<td>User #${exp.owner_id}</td>` : ""}
      <td>${exp.category}</td>
      <td>${exp.description}</td>
      <td>$${Number(exp.amount).toFixed(2)}</td>
      <td><strong>${exp.status}</strong></td>
      ${
        isManager
          ? `<td>
              <button class="btn-approve" onclick="updateStatus(${exp.id}, 'APPROVED')">Approve</button>
              <button class="btn-reject" onclick="updateStatus(${exp.id}, 'REJECTED')">Reject</button>
              <button class="btn-delete" onclick="deleteExpense(${exp.id})">Delete</button>
            </td>`
          : ""
      }
    `;
    tbody.appendChild(tr);
  });
}

// Load the expenses this user is allowed to see
async function fetchExpenses() {
  const token = localStorage.getItem("token");
  const res = await fetch("/api/expenses", {
    headers: { Authorization: `Bearer ${token}` },
  });
  const expenses = await res.json();
  renderExpenses(expenses);
}

// Fetch a single expense and set URL to /expenses/{id}
async function openExpenseById(id, updateUrl = true) {
  const token = localStorage.getItem("token");
  const searchErr = document.getElementById("search-error");
  searchErr.textContent = "";
  document.getElementById("search-id").value = id;

  if (updateUrl) navigateTo(`/expenses/${id}`);

  const res = await fetch(`/api/expenses/${id}`, {
    headers: { Authorization: `Bearer ${token}` },
  });

  if (res.ok) {
    const expense = await res.json();
    document.getElementById("table-title").textContent = `Expense #${id} Details`;
    renderExpenses([expense]);
  } else {
    const err = await res.json().catch(() => ({}));
    document.getElementById("expenses-tbody").innerHTML = "";
    searchErr.textContent = `${res.status}: ${formatApiError(err, "Expense not found")}`;
  }
}

// Search form submission -> navigates to /expenses/{id}
document.getElementById("search-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = document.getElementById("search-id").value.trim();
  if (!id) return;
  await openExpenseById(id, true);
});

// Reset button -> returns to /user or /manager and loads all expenses
document.getElementById("reset-search-btn").addEventListener("click", async () => {
  document.getElementById("search-id").value = "";
  document.getElementById("search-error").textContent = "";
  const homePath = currentUser.role === "manager" ? "/manager" : "/user";
  navigateTo(homePath);
  document.getElementById("table-title").textContent =
    currentUser.role === "manager"
      ? "All Company Expenses (Manager Audit View)"
      : "My Submitted Expenses";
  await fetchExpenses();
});

// Create new expense
document.getElementById("expense-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const token = localStorage.getItem("token");
  const msgEl = document.getElementById("expense-msg");
  msgEl.textContent = "";

  const payload = {
    amount: parseFloat(document.getElementById("exp-amount").value),
    category: document.getElementById("exp-category").value.trim(),
    description: document.getElementById("exp-description").value.trim(),
  };

  const res = await fetch("/api/expenses", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(payload),
  });

  // On success clear the form and reload the table, otherwise show the API error
  if (res.ok) {
    e.target.reset();
    msgEl.textContent = "Expense submitted.";
    const homePath = currentUser.role === "manager" ? "/manager" : "/user";
    navigateTo(homePath);
    await fetchExpenses();
  } else {
    const err = await res.json().catch(() => ({}));
    alert(formatApiError(err, "Failed to submit expense"));
  }
});

// Manager-only status update
async function updateStatus(id, status) {
  const token = localStorage.getItem("token");
  const res = await fetch(`/api/expenses/${id}/status`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ status: status.toUpperCase() }),
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    alert(formatApiError(err, "Failed to update expense status"));
    return;
  }

  // Refresh the single-expense view if one is open, otherwise reload the list
  const match = window.location.pathname.match(/^\/expenses\/(\d+)$/);
  if (match) {
    await openExpenseById(match[1], false);
  } else {
    await fetchExpenses();
  }
}

// Manager-only delete
async function deleteExpense(id) {
  const token = localStorage.getItem("token");
  const res = await fetch(`/api/expenses/${id}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${token}` },
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    alert(formatApiError(err, "Failed to delete expense"));
    return;
  }

  const homePath = currentUser.role === "manager" ? "/manager" : "/user";
  navigateTo(homePath);
  await fetchExpenses();
}

// Logout -> returns to /login
document.getElementById("logout-btn").addEventListener("click", () => {
  localStorage.removeItem("token");
  currentUser = null;
  setAuthMode(false, true);
});

// Sync UI view with the current URL path on load and browser Back/Forward buttons
async function syncRoute() {
  const path = window.location.pathname;
  const token = localStorage.getItem("token");

  // No token means the user is logged out
  if (!token) {
    setAuthMode(path === "/register", false);
    if (path !== "/login" && path !== "/register") {
      navigateTo("/login", true);
    }
    return;
  }

  // Ask the API who the token belongs to, an invalid token fails here
  const meRes = await fetch("/api/users/me", {
    headers: { Authorization: `Bearer ${token}` },
  });

  if (!meRes.ok) {
    localStorage.removeItem("token");
    setAuthMode(false, true);
    return;
  }

  currentUser = await meRes.json();
  authSection.classList.add("hidden");
  dashboardSection.classList.remove("hidden");

  document.getElementById("welcome-msg").textContent = `Welcome, ${currentUser.username}`;
  document.getElementById("role-badge").textContent = currentUser.role;

  const isManager = currentUser.role === "manager";
  const defaultHome = isManager ? "/manager" : "/user";

  // Show the manager-only columns only to managers
  document.querySelectorAll(".mgr-col").forEach((el) => {
    el.classList.toggle("hidden", !isManager);
  });

  // /expenses/{id} opens that expense, any other path opens the home page
  const expenseMatch = path.match(/^\/expenses\/(\d+)$/);
  if (expenseMatch) {
    await openExpenseById(expenseMatch[1], false);
  } else {
    if (path !== defaultHome) {
      navigateTo(defaultHome, true);
    }
    document.getElementById("table-title").textContent = isManager
      ? "All Company Expenses (Manager Audit View)"
      : "My Submitted Expenses";
    await fetchExpenses();
  }
}

// Re-sync the view on Back/Forward and on first load
window.addEventListener("popstate", syncRoute);
syncRoute();