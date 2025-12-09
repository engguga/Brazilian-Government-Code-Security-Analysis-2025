#!/usr/bin/env python3
"""
Interactive Dashboard for Brazilian Government Code Security Analysis.
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from pathlib import Path
import json
import sys

# Add project root to Python path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from config.settings import DATA_DIR

# Page configuration
st.set_page_config(
    page_title="Brazilian Gov Code Security",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        color: #1E3A8A;
        text-align: center;
        margin-bottom: 1rem;
    }
    .sub-header {
        font-size: 1.5rem;
        color: #374151;
        margin-top: 2rem;
        margin-bottom: 1rem;
    }
    .metric-card {
        background-color: #F3F4F6;
        padding: 1rem;
        border-radius: 0.5rem;
        border-left: 4px solid #3B82F6;
    }
    .critical {
        color: #DC2626;
        font-weight: bold;
    }
    .high {
        color: #EA580C;
        font-weight: bold;
    }
    .medium {
        color: #D97706;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)

@st.cache_data
def load_security_data():
    """Load latest security analysis data."""
    results_dir = DATA_DIR / "results"
    
    # Find latest CSV
    csv_files = list(results_dir.glob("security_analysis_*.csv"))
    if not csv_files:
        return pd.DataFrame()
    
    latest_csv = max(csv_files, key=lambda x: x.stat().st_mtime)
    return pd.read_csv(latest_csv)

@st.cache_data
def load_secrets_data():
    """Load latest secrets detection data."""
    results_dir = DATA_DIR / "results"
    
    # Find latest CSV
    csv_files = list(results_dir.glob("secrets_detection_*.csv"))
    if not csv_files:
        return pd.DataFrame()
    
    latest_csv = max(csv_files, key=lambda x: x.stat().st_mtime)
    return pd.read_csv(latest_csv)

@st.cache_data
def load_summary_stats():
    """Load summary statistics."""
    results_dir = DATA_DIR / "results"
    
    # Find latest summary
    summary_files = list(results_dir.glob("*summary*.json"))
    if not summary_files:
        return {}
    
    latest_summary = max(summary_files, key=lambda x: x.stat().st_mtime)
    with open(latest_summary, 'r') as f:
        return json.load(f)

def main():
    """Main dashboard function."""
    
    # Title
    st.markdown('<h1 class="main-header">🔒 Brazilian Government Code Security Analysis</h1>', unsafe_allow_html=True)
    st.markdown("---")
    
    # Load data
    security_df = load_security_data()
    secrets_df = load_secrets_data()
    summary_stats = load_summary_stats()
    
    # Sidebar
    with st.sidebar:
        st.header("📊 Dashboard Controls")
        
        st.subheader("Data Selection")
        show_security = st.checkbox("Show Security Analysis", value=True)
        show_secrets = st.checkbox("Show Secret Detection", value=True)
        
        if not security_df.empty:
            st.subheader("Filters")
            
            # Severity filter
            severities = sorted(security_df['severity'].unique())
            selected_severities = st.multiselect(
                "Severity Levels",
                severities,
                default=severities
            )
            
            # Organization filter
            orgs = sorted(security_df['organization'].unique())
            selected_orgs = st.multiselect(
                "Organizations",
                orgs,
                default=orgs[:3] if len(orgs) > 3 else orgs
            )
            
            # Language filter
            langs = sorted(security_df['language'].unique())
            selected_langs = st.multiselect(
                "Languages",
                langs,
                default=langs
            )
        
        st.markdown("---")
        st.markdown("### 📈 About")
        st.markdown("""
        This dashboard visualizes security vulnerabilities
        and exposed secrets in Brazilian government code repositories.
        
        **Data Sources:**
        - GitHub API
        - Semgrep (SAST)
        - TruffleHog (Secret Detection)
        """)
    
    # Main content
    if security_df.empty and secrets_df.empty:
        st.warning("No data available. Please run the analysis scripts first.")
        return
    
    # Key Metrics Row
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        if not security_df.empty:
            total_vulns = len(security_df)
            st.metric("Total Vulnerabilities", total_vulns)
        else:
            st.metric("Total Vulnerabilities", "N/A")
    
    with col2:
        if not security_df.empty:
            critical_vulns = len(security_df[security_df['severity'] == 'HIGH'])
            st.metric("High Severity", critical_vulns, delta_color="inverse")
        else:
            st.metric("High Severity", "N/A")
    
    with col3:
        if not security_df.empty:
            repos_affected = security_df['repository'].nunique()
            st.metric("Repositories Affected", repos_affected)
        else:
            st.metric("Repositories Affected", "N/A")
    
    with col4:
        if not secrets_df.empty:
            total_secrets = len(secrets_df)
            st.metric("Exposed Secrets", total_secrets, delta_color="inverse")
        else:
            st.metric("Exposed Secrets", "N/A")
    
    st.markdown("---")
    
    # Tabs for different views
    tab1, tab2, tab3, tab4 = st.tabs(["📈 Overview", "🔍 Vulnerabilities", "🔑 Secrets", "📋 Recommendations"])
    
    with tab1:
        st.markdown('<h2 class="sub-header">Security Overview</h2>', unsafe_allow_html=True)
        
        if not security_df.empty:
            # Filter data based on sidebar selections
            filtered_df = security_df.copy()
            
            if 'selected_severities' in locals() and selected_severities:
                filtered_df = filtered_df[filtered_df['severity'].isin(selected_severities)]
            
            if 'selected_orgs' in locals() and selected_orgs:
                filtered_df = filtered_df[filtered_df['organization'].isin(selected_orgs)]
            
            if 'selected_langs' in locals() and selected_langs:
                filtered_df = filtered_df[filtered_df['language'].isin(selected_langs)]
            
            # Create two columns for charts
            col1, col2 = st.columns(2)
            
            with col1:
                # Vulnerabilities by Severity
                severity_counts = filtered_df['severity'].value_counts().reset_index()
                severity_counts.columns = ['Severity', 'Count']
                
                fig1 = px.bar(
                    severity_counts,
                    x='Severity',
                    y='Count',
                    title='Vulnerabilities by Severity',
                    color='Severity',
                    color_discrete_sequence=px.colors.sequential.Reds_r
                )
                st.plotly_chart(fig1, use_container_width=True)
            
            with col2:
                # Vulnerabilities by Language
                language_counts = filtered_df['language'].value_counts().reset_index()
                language_counts.columns = ['Language', 'Count']
                
                fig2 = px.pie(
                    language_counts,
                    values='Count',
                    names='Language',
                    title='Vulnerabilities by Programming Language',
                    hole=0.3
                )
                st.plotly_chart(fig2, use_container_width=True)
            
            # Vulnerabilities by Organization
            org_counts = filtered_df['organization'].value_counts().reset_index()
            org_counts.columns = ['Organization', 'Count']
            
            fig3 = px.bar(
                org_counts,
                x='Count',
                y='Organization',
                title='Vulnerabilities by Organization',
                orientation='h',
                color='Count',
                color_continuous_scale='Viridis'
            )
            st.plotly_chart(fig3, use_container_width=True)
            
            # Top 10 Most Common Vulnerabilities
            st.subheader("Top 10 Most Common Vulnerability Types")
            vuln_counts = filtered_df['check_id'].value_counts().head(10).reset_index()
            vuln_counts.columns = ['Vulnerability Type', 'Count']
            
            # Truncate long vulnerability IDs
            vuln_counts['Vulnerability Type'] = vuln_counts['Vulnerability Type'].apply(
                lambda x: x[:50] + '...' if len(x) > 50 else x
            )
            
            fig4 = px.bar(
                vuln_counts,
                x='Count',
                y='Vulnerability Type',
                title='Top 10 Vulnerability Types',
                orientation='h',
                color='Count',
                color_continuous_scale='Plasma'
            )
            st.plotly_chart(fig4, use_container_width=True)
    
    with tab2:
        st.markdown('<h2 class="sub-header">Detailed Vulnerability Analysis</h2>', unsafe_allow_html=True)
        
        if not security_df.empty:
            # Filter data
            filtered_df = security_df.copy()
            
            if 'selected_severities' in locals() and selected_severities:
                filtered_df = filtered_df[filtered_df['severity'].isin(selected_severities)]
            
            if 'selected_orgs' in locals() and selected_orgs:
                filtered_df = filtered_df[filtered_df['organization'].isin(selected_orgs)]
            
            # Display data table
            st.dataframe(
                filtered_df[[
                    'repository', 'severity', 'check_id', 'message',
                    'language', 'organization'
                ]].sort_values('severity', ascending=False),
                use_container_width=True,
                height=400
            )
            
            # Vulnerability details
            st.subheader("Vulnerability Details")
            
            if not filtered_df.empty:
                selected_vuln = st.selectbox(
                    "Select a vulnerability to view details:",
                    filtered_df.index,
                    format_func=lambda x: f"{filtered_df.loc[x, 'repository']} - {filtered_df.loc[x, 'check_id']}"
                )
                
                if selected_vuln:
                    vuln = filtered_df.loc[selected_vuln]
                    
                    col1, col2 = st.columns(2)
                    
                    with col1:
                        st.metric("Repository", vuln['repository'])
                        st.metric("Severity", vuln['severity'])
                        st.metric("Language", vuln['language'])
                    
                    with col2:
                        st.metric("Organization", vuln['organization'])
                        st.metric("File", vuln['path'].split('/')[-1] if pd.notna(vuln['path']) else "N/A")
                        st.metric("Line", vuln['start_line'])
                    
                    # Vulnerability description
                    st.subheader("Description")
                    st.info(vuln['message'])
                    
                    # Code snippet
                    if pd.notna(vuln['content']):
                        st.subheader("Code Snippet")
                        st.code(vuln['content'], language=vuln['language'].lower())
        else:
            st.info("No vulnerability data available.")
    
    with tab3:
        st.markdown('<h2 class="sub-header">Exposed Secrets Analysis</h2>', unsafe_allow_html=True)
        
        if not secrets_df.empty:
            # Secrets overview
            col1, col2 = st.columns(2)
            
            with col1:
                # Secrets by Detector
                detector_counts = secrets_df['detector'].value_counts().head(10).reset_index()
                detector_counts.columns = ['Detector Type', 'Count']
                
                fig5 = px.bar(
                    detector_counts,
                    x='Count',
                    y='Detector Type',
                    title='Top 10 Secret Types Found',
                    orientation='h',
                    color='Count',
                    color_continuous_scale='Reds'
                )
                st.plotly_chart(fig5, use_container_width=True)
            
            with col2:
                # Verified vs Unverified
                verified_counts = secrets_df['verified'].value_counts().reset_index()
                verified_counts.columns = ['Verified', 'Count']
                verified_counts['Verified'] = verified_counts['Verified'].map({True: 'Verified', False: 'Unverified'})
                
                fig6 = px.pie(
                    verified_counts,
                    values='Count',
                    names='Verified',
                    title='Verified vs Unverified Secrets',
                    color='Verified',
                    color_discrete_map={'Verified': '#EF4444', 'Unverified': '#F59E0B'}
                )
                st.plotly_chart(fig6, use_container_width=True)
            
            # Secrets data table
            st.subheader("Detected Secrets")
            st.dataframe(
                secrets_df[[
                    'repository', 'detector', 'verified',
                    'path', 'line', 'confidence'
                ]].sort_values('verified', ascending=False),
                use_container_width=True,
                height=300
            )
            
            # Critical secrets warning
            critical_detectors = ['AWS', 'API_KEY', 'SECRET', 'PASSWORD', 'TOKEN']
            critical_secrets = secrets_df[
                secrets_df['detector'].str.contains('|'.join(critical_detectors), case=False, na=False)
            ]
            
            if not critical_secrets.empty:
                st.warning(f"🚨 **CRITICAL WARNING**: Found {len(critical_secrets)} potentially critical secrets!")
                
                for _, secret in critical_secrets.head(5).iterrows():
                    with st.expander(f"🔴 {secret['detector']} in {secret['repository']}"):
                        st.write(f"**Path:** {secret['path']}")
                        st.write(f"**Line:** {secret['line']}")
                        st.write(f"**Verified:** {secret['verified']}")
                        st.write(f"**Confidence:** {secret['confidence']}")
        else:
            st.info("No secret detection data available.")
    
    with tab4:
        st.markdown('<h2 class="sub-header">Security Recommendations</h2>', unsafe_allow_html=True)
        
        st.subheader("🔧 Immediate Actions Required")
        
        recommendations = [
            {
                "priority": "CRITICAL",
                "action": "Implement Secure Docker Configuration",
                "description": "Multiple repositories have Docker containers running as root with writable filesystems",
                "affected_repos": security_df[security_df['check_id'].str.contains('docker', case=False)]['repository'].unique()[:3]
            },
            {
                "priority": "HIGH",
                "action": "Remove Hardcoded Secrets from Logs",
                "description": "Sensitive information is being logged in plain text",
                "affected_repos": security_df[security_df['check_id'].str.contains('credential|secret', case=False)]['repository'].unique()[:3]
            },
            {
                "priority": "HIGH",
                "action": "Implement Rate Limiting",
                "description": "APIs are vulnerable to DoS attacks without rate limiting",
                "affected_repos": security_df[security_df['check_id'].str.contains('throttle|rate', case=False)]['repository'].unique()[:3]
            },
            {
                "priority": "MEDIUM",
                "action": "Add Security Headers",
                "description": "Web applications missing critical security headers",
                "affected_repos": security_df[security_df['check_id'].str.contains('header', case=False)]['repository'].unique()[:3]
            }
        ]
        
        for rec in recommendations:
            with st.container():
                col1, col2 = st.columns([1, 3])
                
                with col1:
                    if rec["priority"] == "CRITICAL":
                        st.error(f"**{rec['priority']}**")
                    elif rec["priority"] == "HIGH":
                        st.warning(f"**{rec['priority']}**")
                    else:
                        st.info(f"**{rec['priority']}**")
                
                with col2:
                    st.markdown(f"**{rec['action']}**")
                    st.markdown(f"*{rec['description']}*")
                    
                    if len(rec["affected_repos"]) > 0:
                        st.markdown("**Affected Repositories:**")
                        for repo in rec["affected_repos"]:
                            st.markdown(f"- `{repo}`")
                
                st.markdown("---")
        
        st.subheader("📚 Best Practices")
        
        best_practices = [
            "**Integrate SAST into CI/CD pipelines** - Run Semgrep automatically on every commit",
            "**Implement secret scanning** - Use TruffleHog or similar tools in pre-commit hooks",
            "**Regular security training** - Educate developers on secure coding practices",
            "**Establish vulnerability management process** - Define SLAs for fixing critical issues",
            "**Implement security champions program** - Designate security experts in each team"
        ]
        
        for practice in best_practices:
            st.markdown(f"✅ {practice}")
        
        st.markdown("---")
        st.markdown("### 📄 Report Generation")
        
        if st.button("Generate Comprehensive Report"):
            # This would generate a PDF report
            st.success("Report generation started! This feature will be implemented in the next version.")

if __name__ == "__main__":
    main()
