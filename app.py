import math
import os
import random
import secrets
import sqlite3
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
PER_PAGE = 6
STATUSES = ["Pending", "Preparing", "Out for Delivery", "Delivered", "Cancelled"]
PAYMENTS = ["Cash", "UPI", "Card"]
COLORS = {"Pending": "warning", "Preparing": "info", "Out for Delivery": "primary",
          "Delivered": "success", "Cancelled": "danger"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL, role TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS categories(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
  description TEXT, status TEXT NOT NULL DEFAULT 'Active');
CREATE TABLE IF NOT EXISTS foods(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  category_id INTEGER NOT NULL REFERENCES categories(id),
  price REAL NOT NULL, description TEXT, available INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS customers(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
  phone TEXT NOT NULL, address TEXT NOT NULL, city TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id),
  status TEXT NOT NULL, payment TEXT NOT NULL,
  total REAL NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS order_items(
  id INTEGER PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  food_id INTEGER NOT NULL REFERENCES foods(id),
  quantity INTEGER NOT NULL, price REAL NOT NULL);
"""


# ---------------- Database ----------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db:
        db.close()


def query(sql, params=(), one=False):
    cur = get_db().execute(sql, params)
    return cur.fetchone() if one else cur.fetchall()


def get_or_404(table, row_id):
    row = query(f"SELECT * FROM {table} WHERE id=?", (row_id,), one=True)
    if not row:
        abort(404)
    return row


def init_db():
    db = get_db()
    db.executescript(SCHEMA)
    if query("SELECT COUNT(*) FROM users", one=True)[0]:
        return
    with db:
        for name, pw, role in [("admin", "admin123", "admin"), ("user", "user123", "user")]:
            db.execute("INSERT INTO users(username,password,role) VALUES(?,?,?)",
                       (name, generate_password_hash(pw, method="pbkdf2:sha256"), role))

        menu = {
            "Pizza": [("Margherita", 199), ("Farmhouse", 299), ("Paneer Tikka Pizza", 329)],
            "Burgers": [("Veg Burger", 99), ("Chicken Burger", 149), ("Cheese Blast", 179)],
            "Biryani": [("Veg Biryani", 180), ("Chicken Biryani", 240), ("Mutton Biryani", 340)],
            "South Indian": [("Masala Dosa", 80), ("Idli Vada", 60), ("Uttapam", 90)],
            "Desserts": [("Gulab Jamun", 70), ("Brownie", 120), ("Ice Cream", 90)],
            "Beverages": [("Cold Coffee", 110), ("Fresh Lime Soda", 60), ("Mango Lassi", 80)],
        }
        for cat, items in menu.items():
            cid = db.execute("INSERT INTO categories(name,description) VALUES(?,?)",
                             (cat, f"Freshly prepared {cat.lower()}")).lastrowid
            for name, price in items:
                db.execute("INSERT INTO foods(name,category_id,price,description) VALUES(?,?,?,?)",
                           (name, cid, price, f"Our popular {name.lower()}"))

        names = ["Aarav Patil", "Diya Sharma", "Rohan Kulkarni", "Sneha Desai", "Kiran Naik",
                 "Priya Rao", "Vikram Joshi", "Ananya Hegde", "Rahul Shetty", "Meera Iyer"]
        cities = ["Bengaluru", "Pune", "Mumbai", "Hyderabad", "Mysuru"]
        for i, name in enumerate(names):
            db.execute("INSERT INTO customers(name,email,phone,address,city) VALUES(?,?,?,?,?)",
                       (name, name.split()[0].lower() + "@example.com", f"90000000{i:02d}",
                        f"{i + 12}, Main Road", cities[i % len(cities)]))

        rnd = random.Random(42)
        foods = db.execute("SELECT id,price FROM foods").fetchall()
        for i in range(28):
            when = datetime.now() - timedelta(days=i % 7, minutes=i * 7)
            status = "Delivered" if i % 7 > 1 else rnd.choice(STATUSES)
            lines = [(f["id"], rnd.randint(1, 3), f["price"])
                     for f in rnd.sample(foods, rnd.randint(1, 3))]
            oid = db.execute(
                "INSERT INTO orders(customer_id,status,payment,total,created_at) VALUES(?,?,?,?,?)",
                (rnd.randint(1, 10), status, rnd.choice(PAYMENTS),
                 sum(q * p for _, q, p in lines), when.strftime("%Y-%m-%d %H:%M"))).lastrowid
            db.executemany("INSERT INTO order_items(order_id,food_id,quantity,price) VALUES(?,?,?,?)",
                           [(oid, *line) for line in lines])


# ---------------- Security ----------------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("csrf")
        if not token or request.form.get("csrf") != token:
            abort(400, "Your form expired. Go back, refresh and try again.")


app.jinja_env.globals.update(csrf_token=csrf_token, COLORS=COLORS)


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "role" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if session["role"] != "admin":
            abort(403, "Only an admin can do this.")
        return view(*args, **kwargs)
    return wrapper


# ---------------- Helpers ----------------
def paginate(sql, filters, order_by):
    """filters is a list of (condition, [params]) pairs."""
    where = " WHERE " + " AND ".join(c for c, _ in filters) if filters else ""
    params = [p for _, values in filters for p in values]
    total = query(f"SELECT COUNT(*) FROM ({sql}{where})", params, one=True)[0]
    pages = max(1, math.ceil(total / PER_PAGE))
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = query(f"{sql}{where} ORDER BY {order_by} LIMIT ? OFFSET ?",
                 params + [PER_PAGE, (page - 1) * PER_PAGE])
    return rows, {"page": page, "pages": pages, "total": total}


def arg(name):
    return request.args.get(name, "").strip()


def field(name):
    return request.form.get(name, "").strip()


def save(table, data, row_id=None):
    db, cols = get_db(), list(data)
    with db:
        if row_id:
            sets = ",".join(f"{c}=?" for c in cols)
            db.execute(f"UPDATE {table} SET {sets} WHERE id=?", [*data.values(), row_id])
        else:
            marks = ",".join("?" * len(cols))
            db.execute(f"INSERT INTO {table}({','.join(cols)}) VALUES({marks})",
                       list(data.values()))


def remove(table, row_id, endpoint, in_use):
    get_or_404(table, row_id)
    try:
        with get_db() as db:
            db.execute(f"DELETE FROM {table} WHERE id=?", (row_id,))
        flash("Record deleted.", "success")
    except sqlite3.IntegrityError:
        flash(in_use, "danger")
    return redirect(url_for(endpoint))


# ---------------- Public and auth ----------------
@app.route("/")
def home():
    featured = query("""SELECT f.*, c.name AS category FROM foods f
                        JOIN categories c ON c.id=f.category_id
                        WHERE f.available=1 AND c.status='Active'
                        ORDER BY f.id LIMIT 6""")
    return render_template("home.html", featured=featured)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = query("SELECT * FROM users WHERE username=?", (field("username"),), one=True)
        if user and check_password_hash(user["password"], request.form.get("password", "")):
            session.clear()
            session.update(username=user["username"], role=user["role"])
            flash(f"Welcome, {user['username']}!", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("home"))


# ---------------- Dashboard ----------------
@app.route("/dashboard")
@login_required
def dashboard():
    scalar = lambda sql: query(sql, one=True)[0]
    stats = {
        "Food Items": scalar("SELECT COUNT(*) FROM foods"),
        "Categories": scalar("SELECT COUNT(*) FROM categories"),
        "Customers": scalar("SELECT COUNT(*) FROM customers"),
        "Orders": scalar("SELECT COUNT(*) FROM orders"),
        "Revenue (₹)": round(scalar(
            "SELECT COALESCE(SUM(total),0) FROM orders WHERE status!='Cancelled'")),
    }

    def chart(rows):
        return {"labels": [r[0] for r in rows], "values": [r[1] for r in rows]}

    days = [(datetime.now() - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(6, -1, -1)]
    sales = dict(query("""SELECT date(created_at), SUM(total) FROM orders
                          WHERE status!='Cancelled' AND date(created_at)>=?
                          GROUP BY date(created_at)""", (days[0],)))
    charts = {
        "revenue": {"labels": days, "values": [sales.get(d, 0) for d in days]},
        "status": chart(query("SELECT status, COUNT(*) FROM orders GROUP BY status")),
        "top": chart(query("""SELECT f.name, SUM(oi.quantity) AS n FROM order_items oi
                              JOIN foods f ON f.id=oi.food_id
                              JOIN orders o ON o.id=oi.order_id
                              WHERE o.status!='Cancelled'
                              GROUP BY f.id ORDER BY n DESC LIMIT 5""")),
        "category": chart(query("""SELECT c.name, COUNT(f.id) FROM categories c
                                   LEFT JOIN foods f ON f.category_id=c.id GROUP BY c.id""")),
    }
    recent = query("""SELECT o.*, c.name AS customer FROM orders o
                      JOIN customers c ON c.id=o.customer_id
                      ORDER BY o.created_at DESC LIMIT 5""")
    return render_template("dashboard.html", stats=stats, charts=charts, recent=recent)


# ---------------- Categories ----------------
@app.route("/categories")
@login_required
def category_view():
    filters = []
    if arg("q"):
        filters.append(("(c.name LIKE ? OR c.description LIKE ?)", [f"%{arg('q')}%"] * 2))
    if arg("status"):
        filters.append(("c.status=?", [arg("status")]))
    rows, pg = paginate("""SELECT c.*, (SELECT COUNT(*) FROM foods f
                           WHERE f.category_id=c.id) AS items FROM categories c""",
                        filters, "c.name")
    return render_template("category_view.html", rows=rows, pg=pg)


@app.route("/categories/add", methods=["GET", "POST"], endpoint="category_add")
@app.route("/categories/<int:row_id>/edit", methods=["GET", "POST"], endpoint="category_edit")
@admin_required
def category_form(row_id=None):
    item = get_or_404("categories", row_id) if row_id else {}
    if request.method == "POST":
        item = request.form
        data = {k: field(k) for k in ("name", "description", "status")}
        if not data["name"] or data["status"] not in ("Active", "Inactive"):
            flash("Enter a name and a valid status.", "danger")
        else:
            try:
                save("categories", data, row_id)
                flash("Category saved.", "success")
                return redirect(url_for("category_view"))
            except sqlite3.IntegrityError:
                flash("A category with that name already exists.", "danger")
    return render_template("category_add.html", item=item, row_id=row_id)


@app.route("/categories/<int:row_id>/delete", methods=["POST"])
@admin_required
def category_delete(row_id):
    return remove("categories", row_id, "category_view",
                  "This category still has food items, so it cannot be deleted.")


# ---------------- Food items ----------------
@app.route("/food")
@login_required
def food_view():
    filters = []
    if arg("q"):
        filters.append(("(f.name LIKE ? OR f.description LIKE ?)", [f"%{arg('q')}%"] * 2))
    if arg("category"):
        filters.append(("f.category_id=?", [arg("category")]))
    if arg("available") in ("0", "1"):
        filters.append(("f.available=?", [int(arg("available"))]))
    order = {"price_low": "f.price", "price_high": "f.price DESC"}.get(arg("sort"), "f.name")
    rows, pg = paginate("""SELECT f.*, c.name AS category FROM foods f
                           JOIN categories c ON c.id=f.category_id""", filters, order)
    return render_template("food_view.html", rows=rows, pg=pg,
                           categories=query("SELECT * FROM categories ORDER BY name"))


@app.route("/food/add", methods=["GET", "POST"], endpoint="food_add")
@app.route("/food/<int:row_id>/edit", methods=["GET", "POST"], endpoint="food_edit")
@admin_required
def food_form(row_id=None):
    item = get_or_404("foods", row_id) if row_id else {}
    if request.method == "POST":
        item = request.form
        try:
            data = {"name": field("name"), "category_id": int(field("category_id")),
                    "price": float(field("price")), "description": field("description"),
                    "available": 1 if field("available") == "1" else 0}
            if not data["name"] or not math.isfinite(data["price"]) or data["price"] <= 0:
                raise ValueError
            save("foods", data, row_id)
            flash("Food item saved.", "success")
            return redirect(url_for("food_view"))
        except (ValueError, sqlite3.IntegrityError):
            flash("Enter a name, a category and a price above zero.", "danger")
    return render_template("food_add.html", item=item, row_id=row_id,
                           categories=query("SELECT * FROM categories ORDER BY name"))


@app.route("/food/<int:row_id>/delete", methods=["POST"])
@admin_required
def food_delete(row_id):
    return remove("foods", row_id, "food_view",
                  "This item appears in orders. Mark it unavailable instead.")


# ---------------- Customers ----------------
@app.route("/customers")
@login_required
def customer_view():
    filters = []
    if arg("q"):
        filters.append(("(name LIKE ? OR email LIKE ? OR phone LIKE ?)", [f"%{arg('q')}%"] * 3))
    if arg("city"):
        filters.append(("city=?", [arg("city")]))
    rows, pg = paginate("SELECT * FROM customers", filters, "name")
    cities = query("SELECT DISTINCT city FROM customers ORDER BY city")
    return render_template("customer_view.html", rows=rows, pg=pg, cities=cities)


@app.route("/customers/add", methods=["GET", "POST"], endpoint="customer_add")
@app.route("/customers/<int:row_id>/edit", methods=["GET", "POST"], endpoint="customer_edit")
@login_required
def customer_form(row_id=None):
    item = get_or_404("customers", row_id) if row_id else {}
    if request.method == "POST":
        item = request.form
        data = {k: field(k) for k in ("name", "email", "phone", "address", "city")}
        if not all(data.values()) or "@" not in data["email"]:
            flash("Fill in every field with valid details.", "danger")
        else:
            try:
                save("customers", data, row_id)
                flash("Customer saved.", "success")
                return redirect(url_for("customer_view"))
            except sqlite3.IntegrityError:
                flash("That email is already registered.", "danger")
    return render_template("customer_add.html", item=item, row_id=row_id)


@app.route("/customers/<int:row_id>/delete", methods=["POST"])
@login_required
def customer_delete(row_id):
    return remove("customers", row_id, "customer_view",
                  "This customer has orders. Delete those orders first.")


# ---------------- Orders ----------------
@app.route("/orders")
@login_required
def order_view():
    filters = []
    if arg("q"):
        filters.append(("(c.name LIKE ? OR CAST(o.id AS TEXT)=?)", [f"%{arg('q')}%", arg("q")]))
    if arg("status"):
        filters.append(("o.status=?", [arg("status")]))
    if arg("date"):
        filters.append(("date(o.created_at)=?", [arg("date")]))
    rows, pg = paginate("""SELECT o.*, c.name AS customer,
        (SELECT group_concat(f.name || ' × ' || oi.quantity, ', ')
           FROM order_items oi JOIN foods f ON f.id=oi.food_id
          WHERE oi.order_id=o.id) AS items
        FROM orders o JOIN customers c ON c.id=o.customer_id""",
                        filters, "o.created_at DESC")
    return render_template("order_view.html", rows=rows, pg=pg, statuses=STATUSES)


@app.route("/orders/add", methods=["GET", "POST"], endpoint="order_add")
@app.route("/orders/<int:row_id>/edit", methods=["GET", "POST"], endpoint="order_edit")
@login_required
def order_form(row_id=None):
    item = get_or_404("orders", row_id) if row_id else {}
    existing = query("SELECT * FROM order_items WHERE order_id=?", (row_id,)) if row_id else []
    old_prices = {r["food_id"]: r["price"] for r in existing}
    lines = [{"food_id": r["food_id"], "quantity": r["quantity"]} for r in existing]

    # Orderable food, plus anything already on this order
    foods = [dict(f) for f in query("""SELECT f.id, f.name, f.price, f.available, c.status
                                       FROM foods f JOIN categories c ON c.id=f.category_id
                                       ORDER BY f.name""")
             if (f["available"] and f["status"] == "Active") or f["id"] in old_prices]
    for f in foods:
        f["price"] = old_prices.get(f["id"], f["price"])  # keep the price originally charged

    if request.method == "POST":
        item = request.form
        lines = [{"food_id": a, "quantity": b} for a, b in
                 zip(request.form.getlist("food_id"), request.form.getlist("quantity"))]
        try:
            prices = {f["id"]: f["price"] for f in foods}
            cart = {}
            for line in lines:
                fid, qty = int(line["food_id"]), int(line["quantity"])
                if fid not in prices or not 1 <= qty <= 50:
                    raise ValueError
                cart[fid] = cart.get(fid, 0) + qty
            if not cart or field("status") not in STATUSES or field("payment") not in PAYMENTS:
                raise ValueError
            head = (int(field("customer_id")), field("status"), field("payment"),
                    sum(prices[i] * q for i, q in cart.items()))
            db = get_db()
            with db:  # one transaction for the order and its items
                if row_id:
                    db.execute("""UPDATE orders SET customer_id=?, status=?, payment=?, total=?
                                  WHERE id=?""", (*head, row_id))
                    db.execute("DELETE FROM order_items WHERE order_id=?", (row_id,))
                    oid = row_id
                else:
                    oid = db.execute("""INSERT INTO orders(customer_id,status,payment,total,
                                        created_at) VALUES(?,?,?,?,?)""",
                                     (*head, datetime.now().strftime("%Y-%m-%d %H:%M"))).lastrowid
                db.executemany("""INSERT INTO order_items(order_id,food_id,quantity,price)
                                  VALUES(?,?,?,?)""",
                               [(oid, i, q, prices[i]) for i, q in cart.items()])
            flash("Order saved.", "success")
            return redirect(url_for("order_view"))
        except (ValueError, sqlite3.IntegrityError):
            flash("Choose a customer and valid items (quantity 1 to 50).", "danger")

    return render_template("order_add.html", item=item, row_id=row_id, foods=foods,
                           lines=lines, statuses=STATUSES, payments=PAYMENTS,
                           customers=query("SELECT id,name FROM customers ORDER BY name"))


@app.route("/orders/<int:row_id>/delete", methods=["POST"])
@login_required
def order_delete(row_id):
    return remove("orders", row_id, "order_view", "This order could not be deleted.")


with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")