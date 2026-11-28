from app import create_app

app = create_app()

if __name__ == "__main__":
    # Development server, bound to localhost only.
    app.run(host="127.0.0.1", port=5000, debug=False)
