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

// Switch between Login and Register modes
toggleAuthBtn.addEventListener("click", () => {
  isRegisterMode = !isRegisterMode;
  authError.textContent = "";
  if (isRegisterMode) {
    authTitle.textContent = "Create Account";
    roleGroup.classList.remove("hidden");
    authSubmitBtn.textContent = "Register";
    toggleText.textContent = "Already have an account?";
    toggleAuthBtn.textContent = "Login";
  } else {
    authTitle.textContent = "Sign In";
    roleGroup.classList.add("hidden");
    authSubmitBtn.textContent = "Login";
    toggleText.textContent = "Don't have an account?";
    toggleAuthBtn.textContent = "Register";
  }
});

// Handle Login or Register submission
document.getElementById("auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  authError.textContent = "";

  const username = document.getElementById("username").value.trim();
  const password = document.getElementById("password").value;
  const role = document.getElementById("role").value;

  try {
    if (isRegisterMode) {
      const regRes = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password, role }),
      });
      const regData = await regRes.json();
      if (!regRes.ok) throw new Error(regData.detail || "Registration failed");
    }

    // Log in automatically after registering (or during normal login)
    const loginRes = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const loginData = await loginRes.json();
    if (!loginRes.ok) throw new Error(loginData.detail || "Login failed");

    localStorage.setItem("token", loginData.access_token);
    await loadDashboard();
  } catch (err) {
    authError.textContent = typeof err.message === "string" ? err.message : "Invalid input";
  }
});

// Load user profile and render role-specific view
async function loadDashboard() {
  const token = localStorage.getItem("token");
  if (!token) return;

  const meRes = await fetch("/api/users/me", {
    headers: { Authorization: `Bearer ${token}` },
  });

  if (!meRes.ok) {
    localStorage.removeItem("token");
    return;
  }

  currentUser = await meRes.json();
  authSection.classList.add("hidden");
  dashboardSection.classList.remove("hidden");

  document.getElementById("welcome-msg").textContent = `Welcome, ${currentUser.username}`;
  document.getElementById("role-badge").textContent = currentUser.role;

  const isManager = currentUser.role === "manager";
  document.getElementById("table-title").textContent = isManager
    ? "All Company Expenses (Manager Audit View)"
    : "My Submitted Expenses";

  document.querySelectorAll(".mgr-col").forEach((el) => {
    el.classList.toggle("hidden", !isManager);
  });

  await fetchExpenses();
}

// Fetch and render expenses
async function fetchExpenses() {
  const token = localStorage.getItem("token");
  const res = await fetch("/api/expenses", {
    headers: { Authorization: `Bearer ${token}` },
  });
  const expenses = await res.json();
  const tbody = document.getElementById("expenses-tbody");
  tbody.innerHTML = "";

  const isManager = currentUser.role === "manager";

  expenses.forEach((exp) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${exp.id}</td>
      ${isManager ? `<td>User #${exp.owner_id}</td>` : ""}
      <td>${exp.category}</td>
      <td>${exp.description}</td>
      <td>$${Number(exp.amount).toFixed(2)}</td>
      <td><strong>${exp.status}</strong></td>
      ${
        isManager
          ? `<td>
              <button class="btn-approve" onclick="updateStatus(${exp.id}, 'approved')">Approve</button>
              <button class="btn-reject" onclick="updateStatus(${exp.id}, 'rejected')">Reject</button>
              <button class="btn-delete" onclick="deleteExpense(${exp.id})">Delete</button>
            </td>`
          : ""
      }
    `;
    tbody.appendChild(tr);
  });
}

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

  if (res.ok) {
    e.target.reset();
    msgEl.textContent = "Expense submitted.";
    await fetchExpenses();
  } else {
    const err = await res.json();
    alert(err.detail || "Failed to submit expense");
  }
});

// Manager-only status update
async function updateStatus(id, status) {
  const token = localStorage.getItem("token");
  await fetch(`/api/expenses/${id}/status`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ status }),
  });
  await fetchExpenses();
}

// Manager-only delete
async function deleteExpense(id) {
  const token = localStorage.getItem("token");
  await fetch(`/api/expenses/${id}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${token}` },
  });
  await fetchExpenses();
}

// Logout
document.getElementById("logout-btn").addEventListener("click", () => {
  localStorage.removeItem("token");
  currentUser = null;
  dashboardSection.classList.add("hidden");
  authSection.classList.remove("hidden");
});

// Auto-login on refresh if token exists
loadDashboard();