//! `mail-mcp ui` — TUI профиля: единственное место, где меняются ящик, учётные данные, режим
//! и правила политики.

use std::io::IsTerminal as _;

use anyhow::bail;
use clap::Args;

use crate::setup::PROFILE_ENV;

const UI_HELP: &str = "\
The interactive view of the profiles: the mailbox settings, the credentials (app password or \
OAuth sign-in, stored only in the system keychain), the mail policy (mode and allow rules), \
the journal of messages given to the agent and the registrations in MCP clients. On macOS, \
widening the policy or changing the mailbox asks for Touch ID or the macOS password.

It needs an interactive terminal.";

#[derive(Debug, Clone, Args)]
#[command(after_help = UI_HELP)]
pub struct UiArgs {
    /// Profile to open first [default: the profile list].
    #[arg(long, env = PROFILE_ENV)]
    pub profile: Option<String>,
}

pub async fn run(args: UiArgs) -> anyhow::Result<()> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!(
            "`mail-mcp ui` needs an interactive terminal: run it in a terminal window, not \
             from a script or an agent"
        );
    }
    if let Some(profile) = &args.profile {
        mail_api::credentials::validate_profile_name(profile)?;
    }
    crate::tui::run(args.profile).await
}
