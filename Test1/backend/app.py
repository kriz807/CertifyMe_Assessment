from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
import re
from flask_jwt_extended import JWTManager, create_access_token
from datetime import datetime, timedelta
import uuid

app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = "secret-key"
jwt = JWTManager(app)

# Config
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
reset_tokens = {}
# ======================
# Admin Model
# ======================
class Admin(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(150), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    opportunities = db.relationship('Opportunity', backref='admin', lazy=True)
class Opportunity(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    admin_id = db.Column(db.Integer, db.ForeignKey('admin.id'), nullable=False)

    name = db.Column(db.String(200), nullable=False)
    duration = db.Column(db.String(100), nullable=False)
    start_date = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    skills = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(100), nullable=False)
    future_opportunities = db.Column(db.Text, nullable=False)
    max_applicants = db.Column(db.Integer, nullable=True)
# ======================
# Signup API
# ======================
@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json()

    full_name = data.get("full_name")
    email = data.get("email")
    password = data.get("password")
    confirm_password = data.get("confirm_password")

    # 1️⃣ Check all fields filled
    if not full_name or not email or not password or not confirm_password:
        return jsonify({"error": "All fields are required"}), 400

    # 2️⃣ Validate email format
    email_regex = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    if not re.match(email_regex, email):
        return jsonify({"error": "Invalid email format"}), 400

    # 3️⃣ Password length check
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400

    # 4️⃣ Password match check
    if password != confirm_password:
        return jsonify({"error": "Passwords do not match"}), 400

    # 5️⃣ Check if email already exists
    existing_admin = Admin.query.filter_by(email=email).first()
    if existing_admin:
        return jsonify({"error": "Account already exists"}), 400

    # 6️⃣ Hash password
    hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

    # 7️⃣ Save to database
    new_admin = Admin(
        full_name=full_name,
        email=email,
        password=hashed_password
    )

    db.session.add(new_admin)
    db.session.commit()

    return jsonify({"message": "Account created successfully"}), 201


    # ======================
# Login API
# ======================
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()

    email = data.get("email")
    password = data.get("password")

    # 1️⃣ Check fields
    if not email or not password:
        return jsonify({"error": "Invalid email or password"}), 400

    # 2️⃣ Check if admin exists
    admin = Admin.query.filter_by(email=email).first()

    if not admin:
        return jsonify({"error": "Invalid email or password"}), 401

    # 3️⃣ Check password
    if not bcrypt.check_password_hash(admin.password, password):
        return jsonify({"error": "Invalid email or password"}), 401

    token = create_access_token(identity=admin.id)

    return jsonify({
        "message": "Login successful",
        "token": token,
        "admin_id": admin.id,
        "full_name": admin.full_name
        }), 200

@app.route("/")
def home():
    return "Backend Ready for Signup"

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)

@app.route("/forgot-password", methods=["POST"])
def forgot_password():
    data = request.get_json()
    email = data.get("email")

    admin = Admin.query.filter_by(email=email).first()

    if admin:
        token = str(uuid.uuid4())
        reset_tokens[token] = {
            "email": email,
            "expiry": datetime.utcnow() + timedelta(hours=1)
        }
        print("RESET LINK:", f"http://127.0.0.1:5000/reset-password/{token}")

    return jsonify({"message": "If email exists, reset link sent"}), 200

@app.route("/reset-password/<token>", methods=["POST"])
def reset_password(token):
    data = request.get_json()
    new_password = data.get("new_password")

    if token not in reset_tokens:
        return jsonify({"error": "Invalid or expired link"}), 400

    record = reset_tokens[token]

    if datetime.utcnow() > record["expiry"]:
        return jsonify({"error": "Link expired"}), 400

    admin = Admin.query.filter_by(email=record["email"]).first()

    hashed = bcrypt.generate_password_hash(new_password).decode("utf-8")
    admin.password = hashed

    db.session.commit()

    del reset_tokens[token]

    return jsonify({"message": "Password reset successful"}), 200




@app.route("/opportunity", methods=["POST"])
def create_opportunity():
    data = request.get_json()

    new_opportunity = Opportunity(
        admin_id=data.get("admin_id"),
        name=data.get("name"),
        duration=data.get("duration"),
        start_date=data.get("start_date"),
        description=data.get("description"),
        skills=data.get("skills"),
        category=data.get("category"),
        future_opportunities=data.get("future_opportunities"),
        max_applicants=data.get("max_applicants")
    )

    db.session.add(new_opportunity)
    db.session.commit()

    return jsonify({"message": "Opportunity created successfully"}), 201




@app.route("/opportunities/<int:admin_id>", methods=["GET"])
def get_opportunities(admin_id):

    opportunities = Opportunity.query.filter_by(admin_id=admin_id).all()

    result = []

    for op in opportunities:
        result.append({
            "id": op.id,
            "name": op.name,
            "duration": op.duration,
            "start_date": op.start_date,
            "description": op.description,
            "skills": op.skills,
            "category": op.category,
            "future_opportunities": op.future_opportunities,
            "max_applicants": op.max_applicants
        })

    return jsonify(result), 200