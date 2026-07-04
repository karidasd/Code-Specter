from setuptools import setup, find_packages

setup(
    name="code-specter",
    version="1.0.0",
    description="👁️ AI-Powered Static Code Security Analysis. 100% Local. Zero Data Leaks.",
    author="DarkAIs | karidasd",
    url="https://github.com/karidasd/Code-Specter",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "click>=8.1.0",
        "langchain>=0.2.6",
        "langchain-community>=0.2.6",
        "ollama>=0.2.0",
        "jinja2>=3.1.4",
        "rich>=13.7.0",
        "watchdog>=4.0.0",
        "requests>=2.32.0",
        "packaging>=24.0",
        "flask>=3.0.0",
    ],
    entry_points={
        "console_scripts": [
            "specter=specter.cli:cli",
        ],
    },
    python_requires=">=3.9",
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Topic :: Software Development :: Quality Assurance",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
    ],
)
