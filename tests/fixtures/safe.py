"""Similar to vulnerable.py but safe. Nothing here should be reported."""
# ruff: noqa
import ast
import json
import os
import subprocess

import requests
import yaml
from fastapi import FastAPI
from openai import OpenAI

app = FastAPI()
client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
API_KEY = "your-api-key-goes-here"
ACTIONS = {"list": ["ls"], "date": ["date"]}


def ask(prompt):
    reply = client.chat.completions.create(model="m", messages=[{"role": "user", "content": prompt}])
    return reply.choices[0].message.content


@app.post("/chat")
def chat(question: str):
    messages = [{"role": "system", "content": "You are a helper."}, {"role": "user", "content": question}]
    return client.chat.completions.create(model="m", messages=messages)


def calculator(question):
    return ast.literal_eval(ask(question))


def act(question):
    choice = ask(question)
    if choice == "list":
        subprocess.run(ACTIONS["list"])


def find(question, db):
    name = ask(question)
    return db.execute("SELECT * FROM users WHERE name = ?", (name,))


@app.get("/user")
def user(user_id: int, name: str, db):
    db.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return db.execute("SELECT * FROM users WHERE name = ?", (name,))


@app.get("/ping")
def ping(host: str):
    return subprocess.run(["ping", "-c", "1", "--", host])


def overwritten(question):
    code = ask(question)
    code = "1 + 1"
    return eval(code)


def load(text):
    return json.loads(text), yaml.load(text, Loader=yaml.SafeLoader)


def weather():
    return requests.get("https://example.com/weather", timeout=5)
