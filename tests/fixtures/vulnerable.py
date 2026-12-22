"""Unsafe on purpose. Each `expect` comment names the rule that should fire on that line."""
# ruff: noqa
import os
import pickle
import subprocess as sp

import requests
import yaml
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from flask import request
from langchain_core.messages import SystemMessage
from openai import OpenAI

app = FastAPI()
client = OpenAI()


def ask(prompt):
    reply = client.chat.completions.create(model="m", messages=[{"role": "user", "content": prompt}])
    return reply.choices[0].message.content


@app.post("/chat")
def chat(style: str, question: str):
    messages = [
        {"role": "system", "content": f"You are a helper. Use this style: {style}"},  # expect: AI001
        {"role": "user", "content": question},
    ]
    return client.chat.completions.create(model="m", messages=messages)


def claude(anthropic):
    topic = request.args.get("topic")
    prompt = "Only talk about " + topic
    return anthropic.messages.create(model="m", system=prompt, messages=[])  # expect: AI001


def langchain_prompt():
    rules = input("Rules? ")
    return SystemMessage(content="Rules: {}".format(rules))  # expect: AI001


def calculator(question):
    code = ask(question)
    if code:
        code = code.strip()
    return eval(code)  # expect: AI002


def run_plan(question):
    steps = [line for line in ask(question).splitlines()]
    for step in steps:
        os.system(step)  # expect: AI003
    sp.run(["bash", "-c", steps[0]])  # expect: AI003


def run_sql(sql, db):
    return db.execute(sql)  # expect: AI004


def report(question, db):
    return run_sql(ask(question), db)


def page(llm, question):
    answer = llm.invoke(question)
    return HTMLResponse("<p>" + answer.content + "</p>")  # expect: AI005


def fetch(question):
    url = ask("Give me one URL about " + question)
    return requests.get(url, timeout=5)  # expect: AI006


@app.get("/calc")
def calc(expression: str):
    return eval(expression)  # expect: PY001


@app.get("/ping")
def ping(host: str):
    return sp.check_output("ping -c 1 " + host, shell=True)  # expect: PY002


@app.get("/user")
def user(name: str, db):
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'")  # expect: PY003


def load(path):
    with open(path, "rb") as f:
        data = pickle.load(f)  # expect: PY004
    return data, yaml.load(path)  # expect: PY004
