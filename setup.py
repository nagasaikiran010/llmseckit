from setuptools import setup, find_packages

setup(
    name="llmseckit",
    version="1.0.0",
    description="LLM Security Testing Toolkit — OWASP LLM Top 10 scanner",
    author="Naga Sai Kiran.T",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "requests>=2.31.0",
        "pyyaml>=6.0",
        "click>=8.1.0",
        "jinja2>=3.1.0",
        "flask>=3.0.0",
        "rich>=13.0.0",
        "colorama>=0.4.6",
    ],
    entry_points={
        "console_scripts": [
            "llmseckit=llmseckit.cli:cli",
        ],
    },
    python_requires=">=3.8",
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Topic :: Security",
    ],
)
