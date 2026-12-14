from alembic import context

from server.db.models import Base

target_metadata = Base.metadata


def run():
    connection = context.config.attributes.get("connection")
    if connection is None:  # alembic command line: alembic.ini gives the URL
        from sqlalchemy import engine_from_config, pool

        engine = engine_from_config(context.config.get_section(context.config.config_ini_section, {}),
                                    prefix="sqlalchemy.", poolclass=pool.NullPool)
        with engine.connect() as connection:
            context.configure(connection=connection, target_metadata=target_metadata,
                              render_as_batch=connection.dialect.name == "sqlite")
            with context.begin_transaction():
                context.run_migrations()
        return

    context.configure(connection=connection, target_metadata=target_metadata,
                      render_as_batch=connection.dialect.name == "sqlite")
    with context.begin_transaction():
        context.run_migrations()


run()
