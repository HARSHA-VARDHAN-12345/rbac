import tkinter as tk
from tkinter import filedialog, scrolledtext, messagebox, ttk
import sys
import os
from io import StringIO
from contextlib import redirect_stdout
from main import main as compile_main

class RBACCompilerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("RBAC DSL Compiler GUI")
        self.root.geometry("900x850")
        self.root.configure(bg='#f0f0f0')

        # Set theme
        style = ttk.Style()
        style.theme_use('clam')

        # Configure styles
        style.configure('TLabel', font=('Segoe UI', 10), background='#f0f0f0')
        style.configure('TButton', font=('Segoe UI', 10, 'bold'), padding=6)
        style.configure('Title.TLabel', font=('Segoe UI', 16, 'bold'), foreground='#2c3e50', background='#f0f0f0')
        style.configure('File.TLabel', font=('Segoe UI', 9), background='#ffffff', relief='sunken', padding=5)
        style.configure('Compile.TButton', font=('Segoe UI', 12, 'bold'), background="#97df82", foreground='white')

        # File path variable
        self.file_path = None

        # Create widgets
        self.create_widgets()

    def create_widgets(self):
        # Main container
        main_frame = ttk.Frame(self.root, padding="20")
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Title
        title_label = tk.Label(main_frame, text="🔒 RBAC DSL Compiler", font=('Segoe UI', 16, 'bold'),
                               fg='#2c3e50', bg='#f0f0f0')
        title_label.pack(pady=(0, 20))

        # File selection frame
        file_frame = ttk.LabelFrame(main_frame, text="Policy File Selection", padding="10")
        file_frame.pack(fill=tk.X, pady=(0, 20))

        self.file_label = ttk.Label(file_frame, text="No file selected", style='File.TLabel')
        self.file_label.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        select_button = ttk.Button(file_frame, text="📁 Select Policy File", command=self.select_file)
        select_button.pack(side=tk.RIGHT)

        # Compile button
        compile_button = tk.Button(main_frame, text="⚡ Compile Policy", command=self.compile_policy,
                                   font=('Segoe UI', 12, 'bold'), bg="#79d570", fg='white',
                                   activebackground="#68c7a1", activeforeground='white',
                                   relief='raised', bd=0, padx=20, pady=10)
        compile_button.pack(pady=(0, 20))

        # Hybrid mode checkbox
        self.hybrid_var = tk.BooleanVar()
        hybrid_check = ttk.Checkbutton(main_frame, text="Enable Hybrid Mode (ABAC + Audit Logging)", variable=self.hybrid_var)
        hybrid_check.pack(pady=(0, 10))

        # Natural Language input frame (user can type policy directly)
        nl_frame = ttk.LabelFrame(main_frame, text="Write Natural Language Policy", padding="10")
        nl_frame.pack(fill=tk.BOTH, pady=(0, 20), expand=False)

        self.nl_text = scrolledtext.ScrolledText(nl_frame, wrap=tk.WORD, width=80, height=8,
                                                     font=('Consolas', 10), bg='#ffffff', fg='#2c3e50',
                                                     insertbackground='#2c3e50')
        self.nl_text.pack(fill=tk.BOTH, expand=True)

        btn_frame = ttk.Frame(nl_frame)
        btn_frame.pack(fill=tk.X, pady=(8, 0))

        compile_nl_button = ttk.Button(btn_frame, text="⚡ Compile NL Policy", command=self.compile_nl_policy)
        compile_nl_button.pack(side=tk.LEFT)

        clear_nl_button = ttk.Button(btn_frame, text="🧹 Clear NL Text", command=self.clear_nl_text)
        clear_nl_button.pack(side=tk.RIGHT)

        # Output frame
        output_frame = ttk.LabelFrame(main_frame, text="Processing Output", padding="10")
        output_frame.pack(fill=tk.BOTH, expand=True)

        # Output text area
        self.output_text = scrolledtext.ScrolledText(output_frame, wrap=tk.WORD, width=80, height=35,
                                                     font=('Consolas', 9), bg='#ffffff', fg='#2c3e50',
                                                     insertbackground='#2c3e50')
        self.output_text.pack(fill=tk.BOTH, expand=True)

        # Status bar
        self.status_label = ttk.Label(main_frame, text="Ready", font=('Segoe UI', 8), foreground='#666666')
        self.status_label.pack(anchor=tk.W, pady=(10, 0))

    def clear_nl_text(self):
        self.nl_text.delete('1.0', tk.END)
        self.status_label.config(text="Natural language input cleared", foreground='#3498db')

    def compile_nl_policy(self):
        nl_input = self.nl_text.get('1.0', tk.END).strip()
        if not nl_input:
            messagebox.showerror("Error", "Please write some natural language text first.")
            self.status_label.config(text="Error: No NL input", foreground='#e74c3c')
            return

        # Update status
        self.status_label.config(text="Compiling NL Policy...", foreground='#f39c12')
        self.root.update()

        # Clear previous output
        self.output_text.delete(1.0, tk.END)
        self.output_text.insert(tk.END, "🔄 Starting NL compilation...\n\n")

        output = StringIO()
        try:
            with redirect_stdout(output):
                from nl_to_dsl import compile_nl

                self.status_label.config(text="Compiling Natural Language to DSL", foreground='#2980b9')

                # Use the API client (mock if no key)
                api_key = os.environ.get("ANTHROPIC_API_KEY")
                api_client = None

                if not api_key:
                    from nl_compile import generate_mock_dsl_from_text

                    def smart_mock_api(messages, system):
                        user_content = ""
                        for msg in messages:
                            if msg.get("role") == "user":
                                user_content = msg.get("content", "")
                                break
                        return generate_mock_dsl_from_text(user_content)

                    api_client = smart_mock_api
                    print("Note: Using smart mock API (no ANTHROPIC_API_KEY found)")

                result = compile_nl(nl_input, api_client=api_client, hybrid=self.hybrid_var.get())

                if result.success:
                    print("NL → DSL Conversion SUCCESS")
                    print(f"Generated DSL:\n{result.dsl_source}")
                    print("\n" + "="*50)
                    print("Compiling Generated DSL...")
                    print("="*50)

                    import tempfile
                    with tempfile.NamedTemporaryFile(mode='w', suffix='.rbac', delete=False, encoding='utf-8') as temp_file:
                        temp_file.write(result.dsl_source)
                        temp_dsl_path = temp_file.name

                    try:
                        compile_main(temp_dsl_path, hybrid=self.hybrid_var.get())
                    finally:
                        os.unlink(temp_dsl_path)
                else:
                    print(f"NL → DSL Conversion FAILED: {result.error}")

            self.status_label.config(text="NL compilation completed successfully", foreground='#27ae60')
        except SystemExit as e:
            self.status_label.config(text="NL compilation completed with exit", foreground='#f39c12')
        except Exception as e:
            output.write(f"\n❌ [ERROR] Unexpected error: {e}")
            self.status_label.config(text=f"Error: {str(e)}", foreground='#e74c3c')

        # Display output
        result = output.getvalue()
        self.output_text.delete(1.0, tk.END)
        self.output_text.insert(tk.END, result)

    def select_file(self):
        import os
        initial_dir = os.getcwd()  # Start in current working directory
        sample_nl_dir = os.path.join(initial_dir, 'sample_nl')
        if os.path.exists(sample_nl_dir):
            initial_dir = sample_nl_dir  # Prefer sample_nl directory if it exists
        file_path = filedialog.askopenfilename(
            title="Select Policy File",
            initialdir=initial_dir,
            filetypes=[("All files", "*.*"), ("RBAC files", "*.rbac"), ("Text files", "*.txt"), ("Natural Language files", "*.txt")]
        )
        if file_path:
            self.file_path = file_path
            # Show just the filename, not full path
            filename = os.path.basename(file_path)
            self.file_label.config(text=f"📄 {filename}")
            self.status_label.config(text=f"File selected: {file_path}", foreground='#27ae60')
        else:
            self.status_label.config(text="No file selected", foreground='#666666')

    def compile_policy(self):
        nl_input = self.nl_text.get('1.0', tk.END).strip()
        if not self.file_path and not nl_input:
            messagebox.showerror("Error", "Please select a policy file or write natural language text first.")
            self.status_label.config(text="Error: No input", foreground='#e74c3c')
            return

        # Update status
        self.status_label.config(text="Compiling...", foreground='#f39c12')
        self.root.update()

        # Clear previous output
        self.output_text.delete(1.0, tk.END)
        self.output_text.insert(tk.END, "🔄 Starting compilation...\n\n")

        # Determine source and compiler path
        use_nl_content = nl_input if nl_input else None
        file_extension = '.txt' if use_nl_content else os.path.splitext(self.file_path)[1].lower() if self.file_path else None

        output = StringIO()
        try:
            with redirect_stdout(output):
                if file_extension == '.txt':
                    from nl_to_dsl import compile_nl

                    self.status_label.config(text="Compiling Natural Language to DSL", foreground='#2980b9')
                    # Use the API client (mock if no key)
                    api_key = os.environ.get("ANTHROPIC_API_KEY")
                    api_client = None

                    if not api_key:
                        from nl_compile import generate_mock_dsl_from_text

                        def smart_mock_api(messages, system):
                            user_content = ""
                            for msg in messages:
                                if msg.get("role") == "user":
                                    user_content = msg.get("content", "")
                                    break
                            return generate_mock_dsl_from_text(user_content)

                        api_client = smart_mock_api
                        print("Note: Using smart mock API (no ANTHROPIC_API_KEY found)")

                    nl_content = use_nl_content if use_nl_content is not None else ""
                    if not nl_content and self.file_path:
                        with open(self.file_path, 'r', encoding='utf-8') as f:
                            nl_content = f.read()

                    result = compile_nl(nl_content, api_client=api_client, hybrid=self.hybrid_var.get())

                    if result.success:
                        print("NL → DSL Conversion SUCCESS")
                        print(f"Generated DSL:\n{result.dsl_source}")
                        print("\n" + "="*50)
                        print("Compiling Generated DSL...")
                        print("="*50)

                        import tempfile
                        with tempfile.NamedTemporaryFile(mode='w', suffix='.rbac', delete=False, encoding='utf-8') as temp_file:
                            temp_file.write(result.dsl_source)
                            temp_dsl_path = temp_file.name

                        try:
                            compile_main(temp_dsl_path, hybrid=self.hybrid_var.get())
                        finally:
                            os.unlink(temp_dsl_path)
                    else:
                        print(f"NL → DSL Conversion FAILED: {result.error}")
                else:
                    # Use regular compiler for .rbac files
                    compile_main(self.file_path, hybrid=self.hybrid_var.get())

            self.status_label.config(text="Compilation completed successfully", foreground='#27ae60')
        except SystemExit as e:
            self.status_label.config(text="Compilation completed with exit", foreground='#f39c12')
        except Exception as e:
            output.write(f"\n❌ [ERROR] Unexpected error: {e}")
            self.status_label.config(text=f"Error: {str(e)}", foreground='#e74c3c')

        # Display output
        result = output.getvalue()
        self.output_text.delete(1.0, tk.END)
        self.output_text.insert(tk.END, result)


if __name__ == "__main__":
    root = tk.Tk()
    app = RBACCompilerGUI(root)
    root.mainloop()