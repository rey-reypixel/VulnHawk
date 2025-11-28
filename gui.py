import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import os
import sys
import subprocess
from auto_pentest import run_recon, run_vulnerability_scan, generate_report

class TextRedirector:
    """Redirect stdout/stderr to a tkinter text widget (thread-safe)"""
    def __init__(self, text_widget, root):
        self.text_widget = text_widget
        self.root = root
        self.queue = []
        
    def write(self, message):
        if message.strip():  # Only log non-empty messages
            # Schedule GUI update in main thread
            self.root.after(0, lambda: self._update_text(message))
    
    def _update_text(self, message):
        """Update text widget (called in main thread)"""
        self.text_widget.insert(tk.END, message)
        self.text_widget.see(tk.END)
    
    def flush(self):
        pass

class VulnHawkGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("VulnHawk - Automated Penetration Testing System")
        self.root.geometry("900x750")
        self.root.resizable(True, True)
        
        # Variables
        self.target_var = tk.StringVar()
        self.scanning = False
        self.open_ports = {}
        self.os_info = {}
        self.vulnerabilities = []
        self.original_stdout = sys.stdout
        self.original_stderr = sys.stderr
        
        # Configure style
        style = ttk.Style()
        style.theme_use('clam')
        
        # Configure colors
        self.bg_color = "#2b2b2b"
        self.fg_color = "#ffffff"
        self.accent_color = "#0078d4"
        self.success_color = "#00c853"
        self.warning_color = "#ff9800"
        self.error_color = "#f44336"
        
        self.setup_ui()
        
    def setup_ui(self):
        # Main container
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(3, weight=1)
        main_frame.rowconfigure(5, weight=1)
        
        # Title
        title_label = tk.Label(
            main_frame,
            text="🦅 VulnHawk - Automated Penetration Testing",
            font=("Arial", 16, "bold"),
            fg=self.accent_color
        )
        title_label.grid(row=0, column=0, pady=(0, 20))
        
        # Target input section
        input_frame = ttk.LabelFrame(main_frame, text="Target Configuration", padding="10")
        input_frame.grid(row=1, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        input_frame.columnconfigure(1, weight=1)
        
        ttk.Label(input_frame, text="Target:").grid(row=0, column=0, padx=(0, 10), sticky=tk.W)
        target_entry = ttk.Entry(input_frame, textvariable=self.target_var, font=("Arial", 10))
        target_entry.grid(row=0, column=1, sticky=(tk.W, tk.E), padx=(0, 10))
        target_entry.insert(0, "scanme.nmap.org")
        
        # Scan button
        self.scan_button = tk.Button(
            input_frame,
            text="Start Scan",
            command=self.start_scan,
            bg=self.accent_color,
            fg="white",
            font=("Arial", 10, "bold"),
            relief=tk.FLAT,
            padx=20,
            pady=5,
            cursor="hand2"
        )
        self.scan_button.grid(row=0, column=2)
        
        # Progress section
        progress_frame = ttk.LabelFrame(main_frame, text="Scan Progress", padding="10")
        progress_frame.grid(row=2, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        progress_frame.columnconfigure(0, weight=1)
        
        self.progress_var = tk.StringVar(value="Ready to scan...")
        self.progress_label = ttk.Label(progress_frame, textvariable=self.progress_var)
        self.progress_label.grid(row=0, column=0, sticky=tk.W)
        
        self.progress_bar = ttk.Progressbar(
            progress_frame,
            mode='indeterminate',
            length=400
        )
        self.progress_bar.grid(row=1, column=0, sticky=(tk.W, tk.E), pady=(5, 0))
        
        # Log output section
        log_frame = ttk.LabelFrame(main_frame, text="Scan Output", padding="10")
        log_frame.grid(row=3, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
        
        self.log_text = scrolledtext.ScrolledText(
            log_frame,
            height=10,
            font=("Consolas", 9),
            bg="#1e1e1e",
            fg="#d4d4d4",
            insertbackground="#ffffff",
            wrap=tk.WORD
        )
        self.log_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Results section - using notebook for tabs
        results_notebook = ttk.Notebook(main_frame)
        results_notebook.grid(row=4, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        results_notebook.columnconfigure(0, weight=1)
        
        # Open Ports tab
        ports_frame = ttk.Frame(results_notebook, padding="10")
        results_notebook.add(ports_frame, text="Open Ports")
        ports_frame.columnconfigure(0, weight=1)
        ports_frame.rowconfigure(0, weight=1)
        
        self.ports_tree = ttk.Treeview(
            ports_frame,
            columns=("Port", "Protocol", "Service", "Version"),
            show="headings",
            height=6
        )
        self.ports_tree.heading("Port", text="Port")
        self.ports_tree.heading("Protocol", text="Protocol")
        self.ports_tree.heading("Service", text="Service")
        self.ports_tree.heading("Version", text="Version/Product")
        self.ports_tree.column("Port", width=80)
        self.ports_tree.column("Protocol", width=80)
        self.ports_tree.column("Service", width=150)
        self.ports_tree.column("Version", width=300)
        self.ports_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        ports_scrollbar = ttk.Scrollbar(ports_frame, orient="vertical", command=self.ports_tree.yview)
        ports_scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))
        self.ports_tree.configure(yscrollcommand=ports_scrollbar.set)
        
        # Vulnerabilities tab
        vulns_frame = ttk.Frame(results_notebook, padding="10")
        results_notebook.add(vulns_frame, text="Vulnerabilities")
        vulns_frame.columnconfigure(0, weight=1)
        vulns_frame.rowconfigure(0, weight=1)
        
        self.vulns_tree = ttk.Treeview(
            vulns_frame,
            columns=("Severity", "Name"),
            show="headings",
            height=6
        )
        self.vulns_tree.heading("Severity", text="Severity")
        self.vulns_tree.heading("Name", text="Vulnerability Name")
        self.vulns_tree.column("Severity", width=120)
        self.vulns_tree.column("Name", width=400)
        self.vulns_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        self.vulns_tree.bind("<Double-1>", self.show_vulnerability_details)
        
        vulns_scrollbar = ttk.Scrollbar(vulns_frame, orient="vertical", command=self.vulns_tree.yview)
        vulns_scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))
        self.vulns_tree.configure(yscrollcommand=vulns_scrollbar.set)
        
        # Action buttons section
        action_frame = ttk.Frame(main_frame, padding="10")
        action_frame.grid(row=5, column=0, sticky=(tk.W, tk.E))
        action_frame.columnconfigure(0, weight=1)
        
        self.report_button = tk.Button(
            action_frame,
            text="Generate Report",
            command=self.generate_report,
            bg=self.success_color,
            fg="white",
            font=("Arial", 10, "bold"),
            relief=tk.FLAT,
            padx=20,
            pady=5,
            cursor="hand2",
            state=tk.DISABLED
        )
        self.report_button.grid(row=0, column=0, padx=5)
        
        self.open_report_button = tk.Button(
            action_frame,
            text="Open Report Folder",
            command=self.open_report_folder,
            bg="#6c757d",
            fg="white",
            font=("Arial", 10),
            relief=tk.FLAT,
            padx=20,
            pady=5,
            cursor="hand2"
        )
        self.open_report_button.grid(row=0, column=1, padx=5)
        
        self.clear_button = tk.Button(
            action_frame,
            text="Clear Results",
            command=self.clear_results,
            bg=self.warning_color,
            fg="white",
            font=("Arial", 10),
            relief=tk.FLAT,
            padx=20,
            pady=5,
            cursor="hand2"
        )
        self.clear_button.grid(row=0, column=2, padx=5)
        
        # Status bar
        self.status_var = tk.StringVar(value="Ready")
        status_bar = ttk.Label(
            main_frame,
            textvariable=self.status_var,
            relief=tk.SUNKEN,
            anchor=tk.W,
            padding="5"
        )
        status_bar.grid(row=6, column=0, sticky=(tk.W, tk.E), pady=(10, 0))
        
        self.log("VulnHawk GUI initialized. Ready to scan.")
        
    def log(self, message):
        """Add a message to the log output"""
        self.log_text.insert(tk.END, f"{message}\n")
        self.log_text.see(tk.END)
        self.root.update_idletasks()
    
    def redirect_output(self):
        """Redirect stdout/stderr to the log widget"""
        sys.stdout = TextRedirector(self.log_text, self.root)
        sys.stderr = TextRedirector(self.log_text, self.root)
    
    def restore_output(self):
        """Restore original stdout/stderr"""
        sys.stdout = self.original_stdout
        sys.stderr = self.original_stderr
        
    def start_scan(self):
        """Start the penetration test scan in a separate thread"""
        if self.scanning:
            messagebox.showwarning("Scan in Progress", "A scan is already in progress. Please wait.")
            return
        
        target = self.target_var.get().strip()
        if not target:
            messagebox.showerror("Error", "Please enter a target IP address or domain name.")
            return
        
        # Reset UI
        self.scanning = True
        self.scan_button.config(state=tk.DISABLED, text="Scanning...")
        self.progress_bar.start(10)
        self.progress_var.set(f"Scanning {target}...")
        self.status_var.set(f"Scanning {target}...")
        self.open_ports = {}
        self.os_info = {}
        self.vulnerabilities = []
        self.clear_results_display()
        self.report_button.config(state=tk.DISABLED)
        self.log_text.delete(1.0, tk.END)
        
        # Start scan in thread
        thread = threading.Thread(target=self.run_scan, args=(target,), daemon=True)
        thread.start()
        
    def run_scan(self, target):
        """Run the actual scan (called in thread)"""
        try:
            # Redirect output to GUI log
            self.root.after(0, self.redirect_output)
            
            self.log(f"[*] Starting scan on target: {target}")
            self.log("=" * 60)
            
            # Enhanced Reconnaissance
            self.root.after(0, lambda: self.progress_var.set("Running enhanced reconnaissance scan..."))
            self.log("[*] Starting Enhanced Reconnaissance scan...")
            recon_results = run_recon(target)
            
            # Extract ports and OS information
            self.open_ports = recon_results.get('ports', {})
            self.os_info = recon_results.get('os', {})
            
            # Update ports display
            self.root.after(0, self.update_ports_display)
            
            if not self.open_ports:
                self.root.after(0, lambda: self.progress_var.set("No open ports found."))
                self.log("[!] No open ports found.")
            else:
                self.log(f"[+] Found {len(self.open_ports)} open port(s).")
            
            # Display OS information if available
            if self.os_info:
                if 'name' in self.os_info:
                    accuracy = self.os_info.get('accuracy', '0')
                    self.log(f"[+] OS Detected: {self.os_info['name']} (Accuracy: {accuracy}%)")
            
            # Vulnerability Scan
            self.root.after(0, lambda: self.progress_var.set("Running vulnerability scan..."))
            self.log("\n[*] Starting Vulnerability Scan...")
            vulnerabilities = run_vulnerability_scan(target, self.open_ports)
            self.vulnerabilities = vulnerabilities
            
            # Update vulnerabilities display
            self.root.after(0, self.update_vulnerabilities_display)
            
            if not vulnerabilities:
                self.log("[+] No vulnerabilities found.")
            else:
                self.log(f"[+] Found {len(vulnerabilities)} vulnerability/vulnerabilities.")
            
            # Complete
            self.root.after(0, lambda: self.progress_var.set("Scan complete!"))
            self.root.after(0, lambda: self.status_var.set(f"Scan complete - Found {len(vulnerabilities)} vulnerabilities"))
            self.log("\n" + "=" * 60)
            self.log("[*] Scan complete!")
            
        except Exception as e:
            error_msg = f"Error during scan: {str(e)}"
            self.log(f"[!] {error_msg}")
            self.root.after(0, lambda: messagebox.showerror("Scan Error", error_msg))
            self.root.after(0, lambda: self.progress_var.set("Scan failed."))
            self.root.after(0, lambda: self.status_var.set("Scan failed"))
        finally:
            # Restore output
            self.root.after(0, self.restore_output)
            self.root.after(0, self.scan_complete)
            
    def scan_complete(self):
        """Called when scan is complete"""
        self.scanning = False
        self.scan_button.config(state=tk.NORMAL, text="Start Scan")
        self.progress_bar.stop()
        self.report_button.config(state=tk.NORMAL)
        
    def update_ports_display(self):
        """Update the open ports tree view"""
        # Clear existing items
        for item in self.ports_tree.get_children():
            self.ports_tree.delete(item)
        
        # Add ports with version information
        for port in sorted(self.open_ports.keys()):
            info = self.open_ports[port]
            protocol = info.get('protocol', 'tcp').upper()
            service = info.get('service', 'unknown')
            version = info.get('version', 'N/A')
            
            # Truncate long version strings for display
            if version != 'N/A' and len(version) > 40:
                version = version[:37] + "..."
            
            self.ports_tree.insert(
                "",
                tk.END,
                values=(port, protocol, service, version)
            )
            
    def update_vulnerabilities_display(self):
        """Update the vulnerabilities tree view"""
        # Clear existing items
        for item in self.vulns_tree.get_children():
            self.vulns_tree.delete(item)
        
        # Sort by severity
        severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Informational': 4}
        sorted_vulns = sorted(
            self.vulnerabilities,
            key=lambda v: severity_order.get(v.get('severity', 'Informational'), 99)
        )
        
        # Add vulnerabilities with color coding
        for vuln in sorted_vulns:
            severity = vuln.get('severity', 'Unknown')
            name = vuln.get('name', 'Unknown')
            
            item = self.vulns_tree.insert("", tk.END, values=(severity, name))
            
            # Tag items by severity for potential styling
            if severity == 'Critical':
                self.vulns_tree.set(item, "Severity", "🔴 " + severity)
            elif severity == 'High':
                self.vulns_tree.set(item, "Severity", "🟠 " + severity)
            elif severity == 'Medium':
                self.vulns_tree.set(item, "Severity", "🟡 " + severity)
            else:
                self.vulns_tree.set(item, "Severity", "🔵 " + severity)
                
    def show_vulnerability_details(self, event):
        """Show detailed information about a selected vulnerability"""
        selection = self.vulns_tree.selection()
        if not selection:
            return
        
        item = selection[0]
        values = self.vulns_tree.item(item, "values")
        vuln_name = values[1]
        
        # Find the vulnerability
        vuln = None
        for v in self.vulnerabilities:
            if v.get('name') == vuln_name:
                vuln = v
                break
        
        if not vuln:
            return
        
        # Create details window
        details_window = tk.Toplevel(self.root)
        details_window.title(f"Vulnerability Details: {vuln_name}")
        details_window.geometry("600x400")
        
        # Create scrolled text widget
        text_widget = scrolledtext.ScrolledText(
            details_window,
            wrap=tk.WORD,
            font=("Arial", 10),
            padx=10,
            pady=10
        )
        text_widget.pack(fill=tk.BOTH, expand=True)
        
        # Add content
        content = f"""VULNERABILITY DETAILS
{'=' * 60}

Name: {vuln.get('name', 'Unknown')}
Severity: {vuln.get('severity', 'Unknown')}

DESCRIPTION/IMPACT:
{'=' * 60}
{vuln.get('description', 'No description available.')}

REMEDIATION STRATEGY:
{'=' * 60}
{vuln.get('remediation', 'No remediation steps available.')}
"""
        text_widget.insert(1.0, content)
        text_widget.config(state=tk.DISABLED)
        
    def generate_report(self):
        """Generate the penetration test report"""
        target = self.target_var.get().strip()
        if not target:
            messagebox.showerror("Error", "No target specified.")
            return
        
        if not self.open_ports and not self.vulnerabilities:
            messagebox.showwarning("No Data", "Please run a scan first before generating a report.")
            return
        
        try:
            self.log("\n[*] Generating report...")
            self.status_var.set("Generating report...")
            self.report_button.config(state=tk.DISABLED)
            
            # Prepare recon data in new format
            recon_data = {
                'ports': self.open_ports,
                'os': self.os_info
            }
            
            report_file = generate_report(target, recon_data, self.vulnerabilities)
            
            if report_file:
                self.log(f"[+] Report generated: {report_file}")
                self.status_var.set(f"Report saved: {report_file}")
                messagebox.showinfo(
                    "Report Generated",
                    f"Report successfully generated!\n\nFile: {report_file}\n\nClick 'Open Report Folder' to view it."
                )
            else:
                raise Exception("Report generation returned None")
                
        except Exception as e:
            error_msg = f"Error generating report: {str(e)}"
            self.log(f"[!] {error_msg}")
            messagebox.showerror("Report Error", error_msg)
            self.status_var.set("Report generation failed")
        finally:
            self.report_button.config(state=tk.NORMAL)
            
    def open_report_folder(self):
        """Open the folder containing the reports"""
        try:
            folder = os.getcwd()
            # Open folder in Windows Explorer
            if os.name == 'nt':
                os.startfile(folder)
            elif os.name == 'posix':
                if sys.platform == 'darwin':
                    subprocess.call(['open', folder])
                else:
                    subprocess.call(['xdg-open', folder])
        except Exception as e:
            messagebox.showerror("Error", f"Could not open folder: {str(e)}")
            
    def clear_results(self):
        """Clear all results"""
        if self.scanning:
            messagebox.showwarning("Scan in Progress", "Cannot clear results while scan is in progress.")
            return
        
        if messagebox.askyesno("Clear Results", "Are you sure you want to clear all results?"):
            self.clear_results_display()
            self.open_ports = {}
            self.os_info = {}
            self.vulnerabilities = []
            self.log_text.delete(1.0, tk.END)
            self.log("Results cleared.")
            self.status_var.set("Ready")
            self.progress_var.set("Ready to scan...")
            
    def clear_results_display(self):
        """Clear the results display widgets"""
        # Clear ports tree
        for item in self.ports_tree.get_children():
            self.ports_tree.delete(item)
        
        # Clear vulnerabilities tree
        for item in self.vulns_tree.get_children():
            self.vulns_tree.delete(item)

def main():
    root = tk.Tk()
    app = VulnHawkGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()

