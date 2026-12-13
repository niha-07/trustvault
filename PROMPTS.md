# AI Prompts & Corrections Log

## Entry 1 - Project Setup & Deployment Plan
- **Goal:** Understand the starter project and prepare it for private GitHub hosting and deployment.
- **What AI suggested / got wrong:** (Write any mistake or gap you noticed, e.g., zip was named Frontend but is actually a Flask backend, missing gunicorn, etc.)
- **What I changed/verified:** (Write what you checked, tested, or fixed yourself.)

## Entry 2 - GitHub Push & Production Server Setup
- **What happened:** Pushing to GitHub using the browser login failed with `127.0.0.1 refused to connect`. Also noticed `requirements.txt` lacked a production WSGI server for Linux hosting.
- **What I did:** Used `git credential-manager github login --device` to authenticate Git via GitHub device code, and added `gunicorn==23.0.0` to `requirements.txt` so Render can serve the Flask app in production.