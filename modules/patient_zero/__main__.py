"""Allow ``python -m modules.patient_zero`` from the project root."""

from modules.patient_zero.cli import app

if __name__ == "__main__":
    app()
