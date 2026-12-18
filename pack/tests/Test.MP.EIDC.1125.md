Accidental delete prevention stops a sync mistake, such as an unselected OU, from deleting many cloud objects at once. This fails when the feature is turned off and shows the threshold when it is on.

#### Remediation action

Turn accidental delete prevention on and set a threshold that suits your directory size. On the sync server, `Enable-ADSyncExportDeletionThreshold` sets it.

#### Related links

- [Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sync-feature-prevent-accidental-deletes)

<!--- Results --->
%TestResult%
