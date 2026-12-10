"""optimize postgres indexes

Revision ID: 8f1a647c8f97
Revises: 6a1c50ade0f3
Create Date: 2026-12-10 15:37:43.369730

"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = '8f1a647c8f97'
down_revision = '6a1c50ade0f3'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute('CREATE EXTENSION IF NOT EXISTS pg_trgm')

    # analysis: drop redundant ix_analysis_uid, switch result_gin_index to jsonb_path_ops, add targeted indexes
    op.drop_index('ix_analysis_uid', table_name='analysis')
    op.drop_index('result_gin_index', table_name='analysis')
    op.create_index('ix_analysis_plugin', 'analysis', ['plugin'], unique=False)
    op.create_index(
        'ix_analysis_failed',
        'analysis',
        ['plugin', 'uid'],
        unique=False,
        postgresql_where=sa.text("result ? 'failed'"),
    )
    op.create_index(
        'ix_analysis_summary',
        'analysis',
        ['summary'],
        unique=False,
        postgresql_using='gin',
        postgresql_where=sa.text('summary IS NOT NULL AND cardinality(summary) > 0'),
    )
    op.create_index(
        'ix_analysis_plugin_uid_nonempty_summary',
        'analysis',
        ['plugin', 'uid'],
        unique=False,
        postgresql_where=sa.text('summary IS NOT NULL AND cardinality(summary) > 0'),
    )
    op.create_index(
        'result_gin_index',
        'analysis',
        ['result'],
        unique=False,
        postgresql_using='gin',
        postgresql_ops={'result': 'jsonb_path_ops'},
    )

    # Drop redundant leftmost-prefix indexes covered by composite primary keys
    op.drop_index('ix_included_files_parent_uid', table_name='included_files')
    op.drop_index('ix_fw_files_root_uid', table_name='fw_files')
    op.drop_index('ix_virtual_file_path_parent_uid', table_name='virtual_file_path')

    # compared_files: add missing FK index on file_uid for ON DELETE CASCADE and reverse lookups
    op.create_index('ix_compared_files_file_uid', 'compared_files', ['file_uid'], unique=False)

    # virtual_file_path: reorder PK so (parent_uid, file_path) lookups (e.g. symlink resolution) use the PK
    op.drop_constraint('_vfp_primary_key', 'virtual_file_path', type_='primary')
    op.create_primary_key('_vfp_primary_key', 'virtual_file_path', ['parent_uid', 'file_path', 'file_uid'])

    # file_object: sha256 exact search, file_name trigram ILIKE/regex search, partial is_firmware index
    op.create_index('ix_file_object_sha256', 'file_object', ['sha256'], unique=False)
    op.create_index(
        'ix_file_object_file_name_trgm',
        'file_object',
        ['file_name'],
        unique=False,
        postgresql_using='gin',
        postgresql_ops={'file_name': 'gin_trgm_ops'},
    )
    op.create_index(
        'ix_file_object_is_firmware',
        'file_object',
        ['uid'],
        unique=False,
        postgresql_where=sa.text('is_firmware'),
    )

    # firmware: submission_date ordering, browse/version composite index, device_class, tags GIN
    op.create_index('ix_firmware_submission_date', 'firmware', [sa.text('submission_date DESC')], unique=False)
    op.create_index(
        'ix_firmware_vendor_device', 'firmware', ['vendor', 'device_name', 'device_part', 'version'], unique=False
    )
    op.create_index('ix_firmware_device_class', 'firmware', ['device_class'], unique=False)
    op.create_index('ix_firmware_tags_gin', 'firmware', ['firmware_tags'], unique=False, postgresql_using='gin')

    # comparison: submission_date ordering
    op.create_index('ix_comparison_submission_date', 'comparison', [sa.text('submission_date DESC')], unique=False)


def downgrade() -> None:
    op.drop_index('ix_comparison_submission_date', table_name='comparison')

    op.drop_index('ix_firmware_tags_gin', table_name='firmware')
    op.drop_index('ix_firmware_device_class', table_name='firmware')
    op.drop_index('ix_firmware_vendor_device', table_name='firmware')
    op.drop_index('ix_firmware_submission_date', table_name='firmware')

    op.drop_index('ix_file_object_is_firmware', table_name='file_object')
    op.drop_index('ix_file_object_file_name_trgm', table_name='file_object')
    op.drop_index('ix_file_object_sha256', table_name='file_object')

    op.drop_constraint('_vfp_primary_key', 'virtual_file_path', type_='primary')
    op.create_primary_key('_vfp_primary_key', 'virtual_file_path', ['parent_uid', 'file_uid', 'file_path'])

    op.drop_index('ix_compared_files_file_uid', table_name='compared_files')

    op.create_index('ix_virtual_file_path_parent_uid', 'virtual_file_path', ['parent_uid'], unique=False)
    op.create_index('ix_fw_files_root_uid', 'fw_files', ['root_uid'], unique=False)
    op.create_index('ix_included_files_parent_uid', 'included_files', ['parent_uid'], unique=False)

    op.drop_index('result_gin_index', table_name='analysis')
    op.drop_index('ix_analysis_plugin_uid_nonempty_summary', table_name='analysis')
    op.drop_index('ix_analysis_summary', table_name='analysis')
    op.drop_index('ix_analysis_failed', table_name='analysis')
    op.drop_index('ix_analysis_plugin', table_name='analysis')
    op.create_index('result_gin_index', 'analysis', ['result'], unique=False, postgresql_using='gin')
    op.create_index('ix_analysis_uid', 'analysis', ['uid'], unique=False)
