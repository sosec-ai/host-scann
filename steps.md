# Getting Started with HostScan: A Simple Guide

This guide will walk you through setting up and using HostScan, a tool that helps you check your computer for security issues. You don't need to be a tech expert to follow these steps!

## 1. What You Need (Prerequisites)

Before you start, make sure you have:

*   **A Linux Computer:** HostScan is designed for Linux operating systems (like Ubuntu, Debian, or Kali Linux).
*   **Python 3.11 or newer:** This is a programming language that HostScan uses. Most modern Linux systems already have it.

## 2. Setting Up HostScan (Installation)

Follow these steps to get HostScan ready on your computer:

### Step 2.1: Open Your Terminal

The "terminal" is where you type commands. You can usually find it by searching for "terminal" or "console" in your applications menu.

### Step 2.2: Go to the Project Folder

Type this command into your terminal and press Enter:

```bash
cd /home/solomon/host-scann
```
*(This command changes your current location to the HostScan project folder.)*

### Step 2.3: Create a Safe Space for HostScan (Virtual Environment)

It's a good practice to keep HostScan's tools separate from other programs on your computer. We do this with something called a "virtual environment."

Type these two commands one by one, pressing Enter after each:

```bash
python3 -m venv venv
source venv/bin/activate
```
*(The first command creates the safe space, and the second one activates it. You should see `(venv)` appear at the beginning of your terminal line, which means it's active.)*

### Step 2.4: Install HostScan's Tools

Now, let's install everything HostScan needs to run. This might take a few moments.

```bash
pip install -e .
```
*(This command installs all the necessary software for HostScan.)*

## 3. Running Your First Scan (CLI - Command Line Interface)

You can run scans directly from the terminal. Let's try a "quick" scan:

### Step 3.1: Run a Quick Scan

Type this command and press Enter:

```bash
python -m system_vuln_scanner run -t quick
```
*(This command tells HostScan to perform a quick security check on your computer.)*

### Step 3.2: Review the Results

After the scan finishes, you'll see some information printed in your terminal. This is a report of what HostScan found. It will also tell you that the scan was saved, along with a unique "Scan ID."

## 4. Using the Web Interface (Web UI)

HostScan also has a nice web interface that you can open in your browser to see scan results and manage scans easily.

### Step 4.1: Start the Web Server

Type this command and press Enter:

```bash
python -m system_vuln_scanner serve --host 127.0.0.1 --port 8765
```
*(This command starts a small web server on your computer that runs the HostScan web interface. Your terminal will look like it's "stuck" or doing something; this means the server is running.)*

### Step 4.2: Open HostScan in Your Web Browser

Now, open your favorite web browser (like Chrome, Firefox, or Edge) and go to this address:

`http://127.0.0.1:8765`

You should now see the HostScan dashboard! You can explore your scan results, run new scans using different "templates," and check various security policies.

### Step 4.3: Stopping the Web Server

When you're done using the web interface, go back to your terminal where the server is running and press `Ctrl + C` (hold down the Control key and press C). This will stop the web server.

## 5. Troubleshooting (If Something Goes Wrong)

*   **"No module named..." or similar errors during installation:** Make sure your virtual environment is active (`(venv)` should be in your terminal prompt) and try `pip install -e .` again.
*   **"Address already in use" or "Port 8765 already in use" when starting the web server:** This means you might already have HostScan or another program running on that port. You can try a different port by adding `--port 8766` (or another number) to the `serve` command:
    ```bash
    python -m system_vuln_scanner serve --host 127.0.0.1 --port 8766
    ```
    Then, open your browser to `http://127.0.0.1:8766`.
*   **Permissions Issues:** If you see "Permission denied" errors, some scans might require higher privileges. You might need to run the scan with `sudo` (e.g., `sudo python -m system_vuln_scanner run --template full`). However, be careful when using `sudo` as it grants powerful access.

That's it! You're now ready to use HostScan to audit your system's security.