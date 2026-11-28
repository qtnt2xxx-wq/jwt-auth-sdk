import os
from setuptools import setup, find_packages

setup(
    name="jwt-auth-sdk",
    version="1.0.0",
    packages=find_packages(),
    install_requires=[
        "PyJWT>=2.8.0",
        "cryptography>=41.0.0"
    ],
    author="Gemini-Free Box",
    description="A secure and robust JWT authentication SDK with revocation support.",
    long_description=open("README.md", encoding="utf-8").read() if os.path.exists("README.md") else "",
    long_description_content_type="text/markdown",
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.8",
)
