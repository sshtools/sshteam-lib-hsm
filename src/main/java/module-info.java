import com.sshteam.lib.hsm.SshTeamServiceExtension;

module com.sshteam.lib.hsm {
	requires transitive com.sshteam.lib;
	requires com.fasterxml.jackson.annotation;
	requires com.jadaptive.hsm;
	requires tools.jackson.databind;
	requires com.sshtools.synergy.client;
	exports com.sshteam.lib.hsm;
	opens com.sshteam.lib.hsm to tools.jackson.databind;
	
	uses SshTeamServiceExtension;
}
