import os
import json
import time
import sqlite3
import secrets
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Header
from fastapi.responses import FileResponse
from pydantic import BaseModel

DB_PATH = os.getenv("DB_PATH", "/data/snowwar.db")
ADMIN_SECRET = os.getenv("ADMIN_SECRET", "luke-admin-2026")
COOLDOWN_SECONDS = int(os.getenv("COOLDOWN_MINUTES", "15")) * 60

router = APIRouter()

def get_db():
  conn = sqlite3.connect(DB_PATH)
  conn.row_factory = sqlite3.Row
  return conn

def init_admin_db(default_zones):
  with get_db() as conn:
    conn.execute("""
      CREATE TABLE IF NOT EXISTS safe_zones (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        polygon_json TEXT NOT NULL
      )
    """)
    count = conn.execute("SELECT COUNT(*) FROM safe_zones").fetchone()[0]
    if count == 0 and default_zones:
      for sz in default_zones:
        conn.execute(
          "INSERT INTO safe_zones (name, polygon_json) VALUES (?, ?)",
          (sz["name"], json.dumps(sz["polygon"]))
        )
    conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.commit()

def get_db_safe_zones():
  with get_db() as conn:
    rows = conn.execute("SELECT id, name, polygon_json FROM safe_zones").fetchall()
    return [{"id": r["id"], "name": r["name"], "polygon": json.loads(r["polygon_json"])} for r in rows]

def verify_admin(x_admin_secret: Optional[str] = Header(None)):
  if not x_admin_secret or not secrets.compare_digest(x_admin_secret, ADMIN_SECRET):
    raise HTTPException(status_code=401, detail="Invalid Admin Secret")
  return True

class SafeZoneCreate(BaseModel):
  name: str
  polygon: List[List[float]]

class HitStatusUpdate(BaseModel):
  status: str # "confirmed", "contested", "pending"

class BonusHitCreate(BaseModel):
  attacker: str
  target: str
  points: int
  reason: str

@router.get("/api/admin/verify", dependencies=[Depends(verify_admin)])
def check_admin_auth():
    return {"ok": True}

@router.get("/admin")
def serve_admin():
  return FileResponse("static/admin.html")

@router.get("/rules")
def serve_rules():
  return FileResponse("static/rules.html")

@router.get("/setup")
def serve_setup():
  return FileResponse("static/setup.html")

@router.post("/api/admin/safezones", dependencies=[Depends(verify_admin)])
def add_safe_zone(req: SafeZoneCreate):
  with get_db() as conn:
    conn.execute(
      "INSERT INTO safe_zones (name, polygon_json) VALUES (?, ?)",
      (req.name.strip(), json.dumps(req.polygon))
    )
    conn.commit()
  return {"ok": True}

@router.delete("/api/admin/safezones/{sz_id}", dependencies=[Depends(verify_admin)])
def delete_safe_zone(sz_id: int):
  with get_db() as conn:
    conn.execute("DELETE FROM safe_zones WHERE id = ?", (sz_id,))
    conn.commit()
  return {"ok": True}

@router.delete("/api/admin/hits/{hit_id}", dependencies=[Depends(verify_admin)])
def delete_hit(hit_id: int):
  with get_db() as conn:
    conn.execute("DELETE FROM hits WHERE id = ?", (hit_id,))
    conn.commit()
  return {"ok": True}

@router.patch("/api/admin/hits/{hit_id}", dependencies=[Depends(verify_admin)])
def update_hit_status(hit_id: int, req: HitStatusUpdate):
  with get_db() as conn:
    conn.execute("UPDATE hits SET status = ?, resolved_at = ? WHERE id = ?", (req.status, int(time.time()), hit_id))
    conn.commit()
  return {"ok": True}

@router.post("/api/admin/hits/custom", dependencies=[Depends(verify_admin)])
def create_custom_hit(req: BonusHitCreate):
  now = int(time.time())
  with get_db() as conn:
    conn.execute("""
      INSERT INTO hits (attacker, target, points, hit_type, distance_m, gps_warning, status, created_at, resolved_at)
      VALUES (?, ?, ?, ?, 0, 0, 'confirmed', ?, ?)
    """, (req.attacker.lower().strip(), req.target.lower().strip(), req.points, req.reason.strip(), now, now))
    conn.commit()
  return {"ok": True}

@router.post("/api/admin/players/{username}/cooldown", dependencies=[Depends(verify_admin)])
def set_player_cooldown(username: str, clear: bool = False):
  until = 0 if clear else int(time.time()) + COOLDOWN_SECONDS
  with get_db() as conn:
    conn.execute("UPDATE players SET cooldown_until = ? WHERE username = ?", (until, username.lower()))
    conn.commit()
  return {"ok": True}

@router.delete("/api/admin/players/{username}", dependencies=[Depends(verify_admin)])
def delete_player(username: str):
  with get_db() as conn:
    conn.execute("DELETE FROM players WHERE username = ?", (username.lower(),))
    conn.commit()
  return {"ok": True}


class RulesUpdate(BaseModel):

  html: str



class ConfigUpdate(BaseModel):

  cooldown_minutes: int

  auto_confirm_minutes: int

  max_speed_kmh: float

  warn_claim_distance_m: float



def get_setting(key: str, default: str) -> str:

  with get_db() as conn:

    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()

    return row["value"] if row else default



def set_setting(key: str, value: str):

  with get_db() as conn:

    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))

    conn.commit()



def get_dynamic_config():

  return {

    "cooldown_minutes": int(get_setting("cooldown_minutes", os.getenv("COOLDOWN_MINUTES", "15"))),

    "auto_confirm_minutes": int(get_setting("auto_confirm_minutes", os.getenv("AUTO_CONFIRM_MINUTES", "30"))),

    "max_speed_kmh": float(get_setting("max_speed_kmh", os.getenv("MAX_SPEED_KMH", "25"))),

    "warn_claim_distance_m": float(get_setting("warn_claim_distance_m", os.getenv("WARN_CLAIM_DISTANCE_M", "200"))),

  }



DEFAULT_RULES_HTML = '''<div class="card">

 <h2>1. Valid Hits & Ammo</h2>

 <ul>

  <li><b>Natural Snow Only:</b> Hand-packed snowballs only. No ice balls, slush rocks, or gravel snow.</li>

  <li><b>Target Zone:</b> Below the neck only (torso, arms, legs, backpack). <b>Headshots do not count</b> and incur a <b>-1 point penalty</b>.</li>

  <li><b>Direct Contact:</b> Splash damage off the ground or walls does not count. Simultaneous trades award points to both players.</li>

 </ul>

</div>

<div class="card">

 <h2>2. Safe Zones & Immunity</h2>

 <ul>

  <li><b>Green Map Polygons:</b> Players inside any shaded green Safe Zone on the map are automatically immune.</li>

  <li><b>Indoors & Transit:</b> Inside any enclosed building or moving vehicle. Walking to/from a parked car is fair game.</li>

  <li><b>Work & Class:</b> Immune while on the clock at work, inside a classroom/exam, or at organized team practice/games.</li>

 </ul>

</div>

<div class="card">

 <h2>3. Cooldowns & Anti-Camping</h2>

 <ul>

  <li><b>Spawn Shield:</b> After a confirmed hit, the target enters a cooldown (blue pin) and cannot be hit or attack others.</li>

  <li><b>No Doorway Camping:</b> Attackers must wait at least <b>15 feet (5 paces)</b> from building doors and parked car doors.</li>

  <li><b>Ghost Mode Penalty:</b> Disabling OwnTracks outside an announced truce event costs <b>-2 points</b>.</li>

 </ul>

</div>

<div class="card">

 <h2>4. Scoring & Verification</h2>

 <ul>

  <li><b>Standard Hit:</b> +1 Point | <b>Long-Range Snipe (30+ ft):</b> +2 Points.</li>

  <li><b>Confirmation:</b> Log hits on the Radar map. Targets have until the auto-confirm timer expires to Confirm or Contest.</li>

  <li><b>Tie-Breakers:</b> 1) Fewest times hit, 2) Head-to-head record, 3) Sunset Sudden-Death Duel (30 paces, 3 snowballs each).</li>

 </ul>

</div>'''



@router.get("/api/rules")

def get_rules():

  return {"html": get_setting("rules_html", DEFAULT_RULES_HTML), "config": get_dynamic_config()}



@router.put("/api/admin/rules", dependencies=[Depends(verify_admin)])

def update_rules(req: RulesUpdate):

  set_setting("rules_html", req.html)

  return {"ok": True}



@router.put("/api/admin/config", dependencies=[Depends(verify_admin)])

def update_config(req: ConfigUpdate):

  set_setting("cooldown_minutes", str(req.cooldown_minutes))

  set_setting("auto_confirm_minutes", str(req.auto_confirm_minutes))

  set_setting("max_speed_kmh", str(req.max_speed_kmh))

  set_setting("warn_claim_distance_m", str(req.warn_claim_distance_m))

  return {"ok": True}

