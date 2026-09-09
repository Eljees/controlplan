from fastapi import FastAPI

app = FastAPI()


@app.get("/admin/dashboard")
def admin_dashboard():
    return {"patients": ["secret-record"]}
